//! The node gRPC service: sandbox lifecycle plus pass-through to guest agents.

#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::pin::Pin;

use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status};

use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use burrow_proto::guest::v1 as guestpb;
use burrow_proto::node::v1 as nodepb;
use burrow_proto::node::v1::node_service_server::NodeService;
use burrow_proxy::policy as proxypolicy;

use crate::sandbox::{BootKernel, RunningSandbox, SandboxManager};

pub struct NodeApi {
    pub sandboxes: SandboxManager,
    pub node_id: std::sync::Arc<std::sync::Mutex<String>>,
    pub data_dir: std::path::PathBuf,
    pub store: std::sync::Arc<burrow_store::Store>,
    /// Guest agent binary, installed into images imported from OCI. Those
    /// images have no init of their own, and a VM booted without one panics.
    /// A macOS template build installs it too.
    pub guest_binary: std::path::PathBuf,
    /// Credentials for registries that need them. Empty means anonymous pulls
    /// only, which covers public images.
    pub registry_credentials: crate::oci::auth::Store,
    /// Registry hosts allowed to be plain HTTP.
    pub insecure_registries: Vec<String>,
    /// Direct sessions open through the Access service, which a revoke ends.
    pub access_sessions: std::sync::Arc<crate::access::Sessions>,
}

impl NodeApi {
    /// Fails unless `id` is a Windows guest, for what only one has.
    async fn require_windows(&self, id: &str) -> Result<(), Status> {
        let sandbox = self.sandboxes.get(id).await?;
        if sandbox.record().guest_os != burrow_vmm::GuestOs::Windows.as_str() {
            return Err(Status::invalid_argument(
                "remote desktop and activation are for windows guests",
            ));
        }
        Ok(())
    }

    /// Removes a sandbox a create made and then failed after.
    async fn delete_failed(&self, id: &str) {
        let id = id.to_string();
        let _ = self
            .sandboxes
            .detached(move |sandboxes| async move { sandboxes.delete(&id).await })
            .await;
    }

    /// Gives a Windows sandbox's Administrator a fresh password and turns
    /// Remote Desktop on, returning the logon.
    async fn enable_remote_desktop(
        &self,
        id: &str,
    ) -> Result<common::RemoteDesktopCredential, Status> {
        let sandbox = self.sandboxes.get(id).await?;
        let password = crate::guestconn::generate_password()
            .map_err(|err| Status::internal(format!("generating a password: {err}")))?;
        let mut agent = sandbox.agent().await?;
        let account = agent
            .set_password(guestpb::SetPasswordRequest {
                password: password.clone(),
                ..Default::default()
            })
            .await?
            .into_inner();
        agent
            .enable_remote_desktop(guestpb::EnableRemoteDesktopRequest::default())
            .await?;
        let username = bounded(account.username, MAX_NAME);
        tracing::info!(sandbox = id, user = username, "remote desktop enabled");
        Ok(common::RemoteDesktopCredential {
            username,
            password,
            port: 3389,
        })
    }

    pub(crate) fn node_id(&self) -> String {
        self.node_id.lock().unwrap().clone()
    }

    /// Follows and feeds a command from a stream other than the one that
    /// started it. `user`, when set, may only reach its own commands.
    pub(crate) async fn attach_stream<S>(
        &self,
        mut inbound: S,
        user: String,
    ) -> Result<BoxStream<api::ExecOutput>, Status>
    where
        S: Stream<Item = Result<api::AttachInput, Status>> + Send + Unpin + 'static,
    {
        use api::attach_input::Input as ApiInput;
        use guestpb::attach_input::Input as AgentInput;

        let Some(ApiInput::Start(start)) = inbound.next().await.transpose()?.and_then(|m| m.input)
        else {
            return Err(Status::invalid_argument(
                "first Attach message must be Start",
            ));
        };
        let command_id = check_command_id(&start.command_id)?;
        let sandbox = self.sandboxes.get(&start.sandbox_id).await?;
        check_exec(&sandbox.policy())?;

        // A command whose whole log is on the node needs nothing from the
        // guest, which may be suspended; anything else is asked about, both
        // for whose it is and for whether it exists at all.
        let is_logged_whole = sandbox.logs.exit_logged(&command_id) == Some(true);
        if is_logged_whole && user.is_empty() {
            return Ok(follow_log(
                &sandbox,
                command_id,
                start.from_offset,
                None,
                None,
            ));
        }
        if !sandbox.agent_has(ATTACH_INPUT).await? {
            return Err(Status::failed_precondition(
                "this sandbox's guest agent cannot attach with input; it is upgraded on the \
                 sandbox's next resume",
            ));
        }
        let mut agent = sandbox.agent().await?;
        let info = agent
            .get_command(guestpb::GetCommandRequest {
                command_id: command_id.clone(),
            })
            .await?
            .into_inner();
        if !user.is_empty() && info.user != user {
            return Err(Status::permission_denied(format!(
                "command {command_id} is not {user}'s"
            )));
        }
        let is_fed = sandbox.agent_has(crate::sandbox::OUTPUT_FEED).await?;
        if is_fed {
            sandbox.ensure_feed();
        }
        // An exit the guest reports and the node has not logged is on its
        // way, or was never fed, as for a command run before the agent was.
        let exit = (info.state == guestpb::CommandState::Exited as i32).then_some(
            burrow_common::cmdlog::Frame::Exit {
                code: info.exit_code,
                signal: info.exit_signal,
            },
        );
        if is_fed && (is_logged_whole || exit.is_some()) {
            return Ok(follow_log(
                &sandbox,
                command_id,
                start.from_offset,
                None,
                exit,
            ));
        }

        // An agent that keeps no output of its own is followed from the node's
        // log, and only given the input.
        let from_offset = if is_fed { u64::MAX } else { start.from_offset };
        let first = guestpb::AttachInput {
            input: Some(AgentInput::Start(guestpb::AttachStart {
                command_id: command_id.clone(),
                from_offset,
            })),
        };
        let outbound = async_stream::stream! {
            yield first;
            while let Some(Ok(msg)) = inbound.next().await {
                let input = match msg.input {
                    Some(ApiInput::Stdin(bytes)) => AgentInput::Stdin(bytes),
                    Some(ApiInput::Resize(size)) => AgentInput::Resize(guestpb::ExecResize {
                        rows: size.rows,
                        cols: size.cols,
                    }),
                    Some(ApiInput::Signal(signal)) => AgentInput::Signal(signal),
                    Some(ApiInput::IsStdinEof(eof)) => AgentInput::IsStdinEof(eof),
                    Some(ApiInput::Start(_)) | None => continue,
                };
                yield guestpb::AttachInput { input: Some(input) };
            }
        };
        let guest = agent.attach(outbound).await?.into_inner();
        if !is_fed {
            return Ok(Box::pin(guest.map(|res| res.map(translate_exec_output))));
        }
        Ok(follow_log(
            &sandbox,
            command_id,
            start.from_offset,
            Some(Box::pin(guest)),
            None,
        ))
    }

    /// Watch, as `user` when one is given.
    pub(crate) async fn watch_as(
        &self,
        req: api::WatchRequest,
        user: String,
    ) -> Result<BoxStream<api::WatchEvent>, Status> {
        let sandbox = self.sandboxes.get(&req.sandbox_id).await?;
        // A watch reports every path under the one it is given, so it is held
        // to the same scopes a listing is.
        check_read_path(&sandbox.policy(), &req.path)?;
        require_files_as_user(&sandbox, &user).await?;
        let mut agent = sandbox.agent().await?;

        let stream = agent
            .watch(guestpb::WatchRequest {
                path: req.path,
                is_recursive: req.is_recursive,
                interval_ms: req.interval_ms,
                user,
            })
            .await?
            .into_inner()
            .map(|res| {
                res.map(|e| api::WatchEvent {
                    kind: e.kind,
                    path: e.path,
                    is_dir: e.is_dir,
                })
            });
        Ok(Box::pin(stream))
    }

    /// One file operation, as `user` when one is given.
    pub(crate) async fn fs_as(
        &self,
        mut req: api::FsRequest,
        user: String,
    ) -> Result<api::FsResponse, Status> {
        let op = req
            .op
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("FsRequest names no op"))?;
        check_fs_size(op)?;
        let user = fs_caller(user, std::mem::take(&mut req.user))?;
        let sandbox = self.sandboxes.get(&req.sandbox_id).await?;
        let policy = sandbox.policy();
        let allowed = fs_paths(op)
            .into_iter()
            .try_for_each(|(path, need)| match need {
                FsNeed::Look => check_read_path(&policy, path),
                FsNeed::Read => check_download(&policy, path),
                FsNeed::Write => check_upload(&policy, path).map(drop),
            })
            .and_then(|()| check_fs_handle(&policy, op));
        if let Err(status) = allowed {
            return fs_refused(&req, status);
        }
        // Required whatever the policy: an agent without it would not hold
        // the scopes or the cap the request carries.
        if !sandbox.agent_has(FS_SCOPED).await? {
            return Err(Status::failed_precondition(
                "this sandbox's guest agent has no Fs call; it is upgraded on the sandbox's \
                 next resume",
            ));
        }
        require_files_as_user(&sandbox, &user).await?;
        let mut agent = sandbox.agent().await?;

        req.user = user;
        let mut guest_req: guestpb::FsRequest = transcode(&req)?;
        // Held by the guest too, through the descriptor each call acts on:
        // the string checks above cannot see where a symlink leads.
        if let Some(fs) = policy.fs {
            guest_req.path_scopes = fs.path_scopes;
            guest_req.max_write_bytes = fs.max_upload_bytes;
        }
        let resp = agent.fs(guest_req).await?;
        transcode(&resp.into_inner())
    }

    /// Exec over any inbound stream, so the Access service can hand on one it
    /// has read the start of.
    pub(crate) async fn exec_stream<S>(
        &self,
        mut inbound: S,
    ) -> Result<BoxStream<api::ExecOutput>, Status>
    where
        S: Stream<Item = Result<api::ExecInput, Status>> + Send + Unpin + 'static,
    {
        // The first message names the sandbox, so it must be read here to
        // route; it is then replayed to the agent without its sandbox_id.
        let first = inbound
            .next()
            .await
            .transpose()?
            .ok_or_else(|| Status::invalid_argument("Exec stream closed before Start"))?;
        let Some(api::exec_input::Input::Start(start)) = first.input else {
            return Err(Status::invalid_argument("first Exec message must be Start"));
        };

        let sandbox = self.sandboxes.get(&start.sandbox_id).await?;
        // Checked here rather than in the guest: the agent is inside the
        // boundary this policy draws, so it cannot be the thing that holds it.
        check_exec(&sandbox.policy())?;
        let mut agent = sandbox.agent().await?;
        sandbox.ensure_feed();

        // A sandbox from an OCI image should behave like that image: its `PATH`
        // is usually the only reason an interpreter installed at an unusual
        // prefix is findable at all. The caller's own values win, because they
        // are the more specific instruction.
        let image = self.sandboxes.environment_of(&sandbox).await;
        let mut env = image.as_map();
        env.extend(sandbox.record().env);
        env.extend(start.env);
        // A Kit sandbox is the image's process: a command in it runs as the
        // image's USER unless the caller names someone else.
        let user = if start.user.is_empty() && sandbox.record().kit.is_some() {
            image.user.clone()
        } else {
            start.user
        };
        let cwd = if !start.cwd.is_empty() {
            start.cwd
        } else if !user.is_empty() && user != image.user {
            // A command running as a user starts in that user's home, which
            // only the guest knows. The image's WORKDIR is the default for
            // the image's own user, not a reason to drop somebody else into
            // a directory that is not theirs.
            String::new()
        } else {
            image.working_dir.clone()
        };

        // Checked here as well as in the guest: the name reaches an argv and a
        // `/etc/passwd` lookup, and the daemon does not take the guest's word
        // for what is safe to send it.
        if !user.is_empty() {
            check_exec_user(&user)?;
        }

        let agent_start = guestpb::ExecInput {
            input: Some(guestpb::exec_input::Input::Start(guestpb::ExecStart {
                cmd: start.cmd,
                env,
                cwd,
                is_pty: start.is_pty,
                rows: start.rows,
                cols: start.cols,
                user,
                is_env_cleared: false,
                log_max_bytes: start.log_max_bytes,
                log_max_files: start.log_max_files,
            })),
        };

        let outbound = async_stream::stream! {
            yield agent_start;
            while let Some(Ok(msg)) = inbound.next().await {
                if let Some(translated) = translate_exec_input(msg) {
                    yield translated;
                }
            }
        };

        let responses = agent.exec(outbound).await?.into_inner();
        let mapped = responses.map(|res| res.map(translate_exec_output));
        Ok(Box::pin(mapped))
    }

    /// Checks a membership change and opens the agent that will make it.
    ///
    /// Both memberships RPCs are the same call with a different verb, so the
    /// validation and the policy check live in one place rather than twice.
    async fn membership(
        &self,
        req: api::GroupMembershipRequest,
    ) -> Result<
        (
            String,
            String,
            burrow_proto::guest::v1::guest_client::GuestClient<tonic::transport::Channel>,
        ),
        Status,
    > {
        check_user_name(&req.user)?;
        check_user_name(&req.group)?;
        let sandbox = self.sandboxes.get(&req.sandbox_id).await?;
        check_exec(&sandbox.policy())?;
        let agent = sandbox.agent().await?;
        Ok((req.user, req.group, agent))
    }

    /// The directory key of the build `digest` names, fetched first where
    /// this node does not hold it.
    async fn held_build(&self, digest: &str) -> Result<String, Status> {
        let key = crate::template::key_of(digest)?;
        self.sandboxes.ensure_build(&key).await?;
        Ok(key)
    }

    /// The environment an imported image declared, if this template came from
    /// one. A template not imported from an image has none.
    async fn image_environment(&self, template: &str) -> crate::oci::ImageEnvironment {
        crate::oci::image_environment(&self.data_dir, template).await
    }

    /// Boots a stopped sandbox, and runs a Kit's startup again on it.
    async fn start(&self, id: &str, kernel: BootKernel) -> Result<common::Sandbox, Status> {
        let starting = id.to_string();
        self.sandboxes
            .detached(move |sandboxes| async move { sandboxes.start(&starting, kernel).await })
            .await?;
        crate::kit::restart(&self.sandboxes, id).await?;
        let record = self.sandboxes.get(id).await?.record();
        if record.activation.is_some() {
            self.sandboxes
                .activate_in_background(id.to_string(), String::new());
        }
        Ok(redact_secrets(record))
    }

    /// Creates a sandbox from a Kit template and walks its lifecycle.
    async fn create_kit(
        &self,
        request: KitCreate,
        recorded: &crate::kit::KitTemplate,
    ) -> Result<common::Sandbox, Status> {
        let KitCreate {
            id,
            build,
            template,
            kit,
            credentials,
            mut policy,
            tags,
            name,
            request_id,
        } = request;
        let plan = crate::kit::plan(
            recorded,
            &kit,
            &credentials,
            &policy.resources.unwrap_or_default(),
        )?;
        let mounts = crate::kit::prepare_volumes(&self.sandboxes, &id, &plan).await?;
        policy.resources = Some(plan.resources.clone());
        policy.network = Some(plan.install_network.clone());
        policy.volumes.extend(mounts);
        validate_policy(&policy)?;

        let outcome = async {
            self.sandboxes
                .create(
                    id.clone(),
                    build,
                    policy,
                    tags,
                    self.node_id(),
                    name,
                    request_id,
                    template,
                    String::new(),
                )
                .await?;
            let provisioned = async {
                let env = plan.env.clone().into_iter().collect();
                self.sandboxes
                    .set_kit(&id, kit, env, credentials, plan.selection.clone())
                    .await?;
                let running = self.sandboxes.get(&id).await?;
                crate::kit::provision(&self.sandboxes, &running, &plan, crate::kit::Boot::Create)
                    .await
            }
            .await;
            if provisioned.is_err() {
                let _ = self.sandboxes.delete(&id).await;
            }
            provisioned
        }
        .await;
        if let Err(err) = outcome {
            crate::kit::remove_volumes(&self.sandboxes, &id).await;
            return Err(err);
        }
        Ok(self.sandboxes.get(&id).await?.record())
    }
}

/// What a Kit sandbox is created from.
struct KitCreate {
    id: String,
    /// The build, by directory key.
    build: String,
    /// The template as the caller named it.
    template: String,
    kit: common::KitSpec,
    credentials: HashMap<String, String>,
    policy: common::Policy,
    tags: HashMap<String, String>,
    name: String,
    request_id: String,
}

/// What an agent lists in its health response when it does file transfers
/// as the user it is handed.
const FILES_AS_USER: &str = "files-as-user";
/// What an agent lists when it serves Attach.
const ATTACH_INPUT: &str = "attach-input";
/// What an agent lists when it serves Fs, holding the path scopes and write
/// cap the request carries.
const FS_SCOPED: &str = "fs-scoped";

/// Refuses to hand a user to an agent that would ignore the field and do the
/// transfer as root.
async fn require_files_as_user(sandbox: &RunningSandbox, user: &str) -> Result<(), Status> {
    if user.is_empty() || sandbox.agent_has(FILES_AS_USER).await? {
        return Ok(());
    }
    Err(Status::failed_precondition(
        "this sandbox's guest agent cannot transfer files as a user; it is upgraded \
         on the sandbox's next resume",
    ))
}

pub(crate) type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

#[tonic::async_trait]
impl NodeService for NodeApi {
    async fn health(
        &self,
        _req: Request<nodepb::NodeHealthRequest>,
    ) -> Result<Response<nodepb::NodeHealthResponse>, Status> {
        Ok(Response::new(nodepb::NodeHealthResponse {
            version: burrow_common::VERSION.into(),
        }))
    }

    async fn set_drain(
        &self,
        req: Request<api::DrainNodeRequest>,
    ) -> Result<Response<api::DrainNodeResponse>, Status> {
        let req = req.into_inner();
        let suspended = self
            .sandboxes
            .set_drain(req.is_draining, req.is_suspending)
            .await;
        Ok(Response::new(api::DrainNodeResponse {
            suspended,
            ..Default::default()
        }))
    }

    // Joins the orchestrator's trace rather than starting a new one, so the
    // node's share of a create is visible against the request that caused it.
    #[tracing::instrument(
        skip_all,
        parent = &burrow_common::telemetry::propagation::remote(req.metadata()),
        fields(sandbox_id, template)
    )]
    async fn create_sandbox(
        &self,
        req: Request<nodepb::NodeCreateRequest>,
    ) -> Result<Response<common::Sandbox>, Status> {
        self.sandboxes.admit()?;
        let req = req.into_inner();
        tracing::Span::current().record("sandbox_id", req.sandbox_id.as_str());
        tracing::Span::current().record("template", req.template.as_str());
        validate_sandbox_id("sandbox_id", &req.sandbox_id)?;
        tracing::info!(build = req.build_digest, "creating a sandbox");
        // Placement should have avoided a draining node, but a race between
        // heartbeats could still land here; refusing keeps drain meaningful.
        if self.sandboxes.is_draining() {
            return Err(Status::failed_precondition("node is draining"));
        }
        let policy = req.policy.unwrap_or_default();
        validate_policy(&policy)?;
        // Each runs the guest's own tools as its administrator, which a
        // sandbox that may not run commands may not have done either.
        if req.is_remote_desktop_enabled || req.activation.is_some() {
            check_exec(&policy)?;
        }
        self.sandboxes.require_checkpointable(&policy)?;
        self.sandboxes.require_lessee(&req.lessee)?;
        burrow_common::tags::validate(&req.tags)?;
        if !req.lessee.is_empty() {
            self.sandboxes.forgo_standbys().await;
        }
        let build = match req.snapshot.is_empty() {
            true => self.held_build(&req.build_digest).await?,
            false => String::new(),
        };
        // A template imported from Kits is provisioned through their
        // lifecycle whether or not the caller passed inputs.
        if req.snapshot.is_empty()
            && let Some(recorded) = self.image_environment(&build).await.kit
        {
            if req.is_remote_desktop_enabled || req.activation.is_some() {
                return Err(Status::invalid_argument(
                    "remote desktop and activation are for windows guests",
                ));
            }
            if req.display_resolution.is_some() {
                return Err(Status::failed_precondition("a kit template has no display"));
            }
            let request = KitCreate {
                id: req.sandbox_id,
                build,
                template: req.template,
                kit: req.kit.unwrap_or_default(),
                credentials: req.credentials,
                policy,
                tags: req.tags,
                name: req.name,
                request_id: req.request_id,
            };
            let mut sandbox = self.create_kit(request, &recorded).await?;
            if !req.node_labels.is_empty() {
                sandbox = self
                    .sandboxes
                    .set_node_labels(&sandbox.id, req.node_labels)
                    .await?;
            }
            if !req.lessee.is_empty() {
                sandbox = self.sandboxes.set_lessee(&sandbox.id, req.lessee).await?;
            }
            return Ok(Response::new(redact_secrets(sandbox)));
        }
        // A create from a snapshot restores rather than boots, and takes its
        // template and shape from what the snapshot holds; it shares nothing
        // with the cold path but the checks above.
        let is_remote_desktop_enabled = req.is_remote_desktop_enabled;
        let activation = req.activation;
        if let Some(activation) = &activation {
            validate_activation(activation)?;
        }
        let display = req.display_resolution;
        if let Some(display) = &display {
            crate::oci::Display::from_proto(display)?;
        }
        let mut sandbox = if req.snapshot.is_empty() {
            self.sandboxes
                .create(
                    req.sandbox_id,
                    build,
                    policy,
                    req.tags,
                    self.node_id(),
                    req.name,
                    req.request_id,
                    req.template,
                    req.lessee.clone(),
                )
                .await?
        } else {
            self.sandboxes
                .create_from_snapshot(
                    req.sandbox_id,
                    req.snapshot,
                    policy,
                    req.tags,
                    self.node_id(),
                    req.name,
                    req.request_id,
                    crate::sandbox::SavedMemory {
                        is_required: req.is_memory_required,
                        unrestorable: req.memory_unrestorable,
                    },
                )
                .await?
        };
        if !req.node_labels.is_empty() {
            sandbox.node_labels = self
                .sandboxes
                .set_node_labels(&sandbox.id, req.node_labels)
                .await?
                .node_labels;
        }
        if !req.lessee.is_empty() {
            sandbox.lessee = self
                .sandboxes
                .set_lessee(&sandbox.id, req.lessee)
                .await?
                .lessee;
        }
        let windows_only = match is_remote_desktop_enabled || activation.is_some() {
            true => self.require_windows(&sandbox.id).await,
            false => Ok(()),
        };
        if let Err(err) = windows_only {
            self.delete_failed(&sandbox.id).await;
            return Err(err);
        }
        if let Some(activation) = activation {
            let recorded = common::WindowsActivation {
                kms_host: activation.kms_host,
                is_product_key_installed: !activation.product_key.is_empty(),
                status: "activating".into(),
                ..Default::default()
            };
            sandbox.activation = self
                .sandboxes
                .set_activation(&sandbox.id, recorded)
                .await?
                .activation;
            self.sandboxes
                .activate_in_background(sandbox.id.clone(), activation.product_key);
        }
        if let Some(display) = display {
            match self.sandboxes.set_display(&sandbox.id, &display).await {
                Ok(record) => sandbox.display = record.display,
                Err(err) => {
                    self.delete_failed(&sandbox.id).await;
                    return Err(err);
                }
            }
        }
        if is_remote_desktop_enabled {
            match self.enable_remote_desktop(&sandbox.id).await {
                Ok(credential) => sandbox.remote_desktop = Some(credential),
                Err(err) => {
                    self.delete_failed(&sandbox.id).await;
                    return Err(Status::new(
                        err.code(),
                        format!("enabling remote desktop: {}", err.message()),
                    ));
                }
            }
        }
        Ok(Response::new(redact_secrets(sandbox)))
    }

    /// Takes a sandbox's state and keeps it as a snapshot object.
    #[tracing::instrument(
        skip_all,
        parent = &burrow_common::telemetry::propagation::remote(req.metadata())
    )]
    async fn create_snapshot(
        &self,
        req: Request<nodepb::NodeCreateSnapshotRequest>,
    ) -> Result<Response<common::Snapshot>, Status> {
        self.sandboxes.admit()?;
        let req = req.into_inner();
        if req.snapshot_id.is_empty() {
            return Err(Status::invalid_argument("snapshot_id is required"));
        }
        let snapshot = self
            .sandboxes
            .create_snapshot(&req.sandbox_id, req.snapshot_id, req.expiration_secs)
            .await?;
        Ok(Response::new(snapshot))
    }

    async fn list_snapshots(
        &self,
        req: Request<nodepb::NodeListSnapshotsRequest>,
    ) -> Result<Response<api::ListSnapshotsResponse>, Status> {
        let sandbox_id = req.into_inner().sandbox_id;
        Ok(Response::new(api::ListSnapshotsResponse {
            snapshots: self
                .sandboxes
                .snapshots()
                .list((!sandbox_id.is_empty()).then_some(sandbox_id.as_str()))
                .await,
        }))
    }

    async fn get_snapshot(
        &self,
        req: Request<api::SnapshotRef>,
    ) -> Result<Response<common::Snapshot>, Status> {
        let snapshot = self.sandboxes.snapshots().get(&req.into_inner().id).await?;
        Ok(Response::new(snapshot))
    }

    async fn delete_snapshot(
        &self,
        req: Request<api::SnapshotRef>,
    ) -> Result<Response<api::DeleteSnapshotResponse>, Status> {
        self.sandboxes
            .snapshots()
            .delete(&req.into_inner().id)
            .await?;
        Ok(Response::new(api::DeleteSnapshotResponse {}))
    }

    type TailEventsStream = BoxStream<common::Event>;

    /// Replays the log after a position, then follows it. Subscribed before
    /// the replay is read, and replay rows win over live ones at the same
    /// position, so nothing between the two is lost or doubled.
    async fn tail_events(
        &self,
        req: Request<nodepb::NodeTailEventsRequest>,
    ) -> Result<Response<Self::TailEventsStream>, Status> {
        let req = req.into_inner();
        let mut live = self.sandboxes.subscribe_events();
        let store = std::sync::Arc::clone(&self.store);
        let stream = async_stream::try_stream! {
            let mut last = req.after_seq;
            loop {
                let rows = store.list_events(last, None, 1000).await
                    .map_err(|err| Status::internal(format!("reading events: {err}")))?;
                if rows.is_empty() {
                    break;
                }
                for row in rows {
                    last = row.seq;
                    yield common::Event::from(row);
                }
            }
            if !req.is_follow {
                return;
            }
            loop {
                match live.recv().await {
                    Ok(event) => {
                        if event.seq > last {
                            last = event.seq;
                            yield event;
                        }
                    }
                    // Fell behind the broadcast: the store still has what was
                    // missed, so read forward from the last position.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let rows = store.list_events(last, None, 1000).await
                            .map_err(|err| Status::internal(format!("reading events: {err}")))?;
                        for row in rows {
                            last = row.seq;
                            yield common::Event::from(row);
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        };
        Ok(Response::new(Box::pin(stream)))
    }

    async fn list_durable_snapshots(
        &self,
        _req: Request<nodepb::NodeListSnapshotsRequest>,
    ) -> Result<Response<api::ListSnapshotsResponse>, Status> {
        Ok(Response::new(api::ListSnapshotsResponse {
            snapshots: self.sandboxes.snapshots().list_remote().await?,
        }))
    }

    async fn create_volume(
        &self,
        req: Request<api::CreateVolumeRequest>,
    ) -> Result<Response<common::Volume>, Status> {
        let req = req.into_inner();
        let volume = self
            .sandboxes
            .volumes()
            .create(&req.name, req.size_mib, req.labels)
            .await?;
        Ok(Response::new(volume))
    }

    async fn list_volumes(
        &self,
        _req: Request<api::ListVolumesRequest>,
    ) -> Result<Response<api::ListVolumesResponse>, Status> {
        Ok(Response::new(api::ListVolumesResponse {
            volumes: self.sandboxes.volumes().list().await,
        }))
    }

    async fn get_volume(
        &self,
        req: Request<api::VolumeRef>,
    ) -> Result<Response<common::Volume>, Status> {
        let volume = self.sandboxes.volumes().get(&req.into_inner().name).await?;
        Ok(Response::new(volume))
    }

    async fn adopt_volume(
        &self,
        req: Request<nodepb::NodeAdoptVolumeRequest>,
    ) -> Result<Response<common::Volume>, Status> {
        let req = req.into_inner();
        let volume = self
            .sandboxes
            .detached(move |sandboxes| async move {
                sandboxes
                    .volumes()
                    .adopt(&req.name, &req.from_node_id)
                    .await
            })
            .await?;
        Ok(Response::new(volume))
    }

    async fn list_durable_volumes(
        &self,
        _req: Request<api::ListVolumesRequest>,
    ) -> Result<Response<api::ListVolumesResponse>, Status> {
        Ok(Response::new(api::ListVolumesResponse {
            volumes: self.sandboxes.volumes().list_remote().await?,
        }))
    }

    async fn purge_volume(
        &self,
        req: Request<api::VolumeRef>,
    ) -> Result<Response<api::DeleteVolumeResponse>, Status> {
        let name = req.into_inner().name;
        self.sandboxes
            .detached(move |sandboxes| async move { sandboxes.volumes().purge_remote(&name).await })
            .await?;
        Ok(Response::new(api::DeleteVolumeResponse {}))
    }

    async fn delete_volume(
        &self,
        req: Request<api::VolumeRef>,
    ) -> Result<Response<api::DeleteVolumeResponse>, Status> {
        let name = req.into_inner().name;
        self.sandboxes
            .detached(move |sandboxes| async move { sandboxes.volumes().delete(&name).await })
            .await?;
        Ok(Response::new(api::DeleteVolumeResponse {}))
    }

    async fn get_sandbox(
        &self,
        req: Request<nodepb::NodeSandboxRef>,
    ) -> Result<Response<common::Sandbox>, Status> {
        let record = self
            .sandboxes
            .record_of(&req.into_inner().sandbox_id)
            .await?;
        Ok(Response::new(redact_secrets(record)))
    }

    async fn delete_sandbox(
        &self,
        req: Request<nodepb::NodeSandboxRef>,
    ) -> Result<Response<nodepb::NodeDeleteResponse>, Status> {
        self.sandboxes.admit()?;
        let id = req.into_inner().sandbox_id;
        let kit = self.sandboxes.record_of(&id).await?.kit.is_some();
        let deleting = id.clone();
        self.sandboxes
            .detached(move |sandboxes| async move { sandboxes.delete(&deleting).await })
            .await?;
        self.access_sessions.forget(&id);
        // Removing the instance ends its storage, retained paths included.
        if kit {
            crate::kit::remove_volumes(&self.sandboxes, &id).await;
        }
        Ok(Response::new(nodepb::NodeDeleteResponse {}))
    }

    async fn stop_sandbox(
        &self,
        req: Request<nodepb::NodeSandboxRef>,
    ) -> Result<Response<common::Sandbox>, Status> {
        self.sandboxes.admit()?;
        let id = req.into_inner().sandbox_id;
        let sandbox = self
            .sandboxes
            .detached(move |sandboxes| async move { sandboxes.stop(&id).await })
            .await?;
        Ok(Response::new(redact_secrets(sandbox)))
    }

    async fn start_sandbox(
        &self,
        req: Request<nodepb::NodeStartRequest>,
    ) -> Result<Response<common::Sandbox>, Status> {
        self.sandboxes.admit()?;
        let req = req.into_inner();
        let kernel = BootKernel::of(req.is_kernel_kept, req.kernel, req.is_build_kernel)?;
        Ok(Response::new(self.start(&req.sandbox_id, kernel).await?))
    }

    /// Replaces a sandbox's root disk under the same id.
    ///
    /// Judged before anything is touched: the replacement composition is
    /// planned and its storage compared against what is retained, and the
    /// new disk is made beside the old one, so a refusal leaves the previous
    /// sandbox as it was; see [`crate::sandbox::SandboxManager::recreate`].
    async fn recreate_sandbox(
        &self,
        req: Request<nodepb::NodeRecreateRequest>,
    ) -> Result<Response<common::Sandbox>, Status> {
        self.sandboxes.admit()?;
        let req = req.into_inner();
        let id = req.sandbox_id;
        let mut previous = self.sandboxes.get(&id).await?.record();
        let mut policy = previous.policy.take().unwrap_or_default();
        let (template, template_ref) = if req.build_digest.is_empty() {
            (
                crate::template::key_of(&previous.build_digest).map_err(|_| {
                    Status::failed_precondition(format!(
                        "sandbox {id} records no build; recreate it from a template"
                    ))
                })?,
                std::mem::take(&mut previous.template),
            )
        } else {
            (self.held_build(&req.build_digest).await?, req.template)
        };
        let Some(recorded) = self.image_environment(&template).await.kit else {
            let replacement = crate::sandbox::Replacement {
                template,
                template_ref,
                policy,
                keep: req.keep,
            };
            let sandbox = self
                .sandboxes
                .detached(move |sandboxes| async move {
                    sandboxes
                        .recreate(&id, replacement, |_| async { Ok(()) })
                        .await
                })
                .await?;
            return Ok(Response::new(redact_secrets(sandbox)));
        };
        let mut kit = previous.kit.unwrap_or_default();
        if let Some(replacement) = req.kit {
            kit.args.extend(replacement.args);
            kit.env.extend(replacement.env);
            kit.reject_types = replacement.reject_types;
        }
        let mut credentials = previous.kit_credentials;
        credentials.extend(req.credentials);
        // The kit's own contributions are rebuilt from the new composition;
        // what the caller set outside the kit stays.
        policy
            .volumes
            .retain(|m| !m.is_tmpfs && !m.volume.starts_with("kit-"));
        let plan = crate::kit::plan(
            &recorded,
            &kit,
            &credentials,
            &policy.resources.unwrap_or_default(),
        )?;
        let mounts = crate::kit::prepare_volumes(&self.sandboxes, &id, &plan).await?;
        policy.resources = Some(plan.resources.clone());
        policy.network = Some(plan.install_network.clone());
        policy.volumes.extend(mounts);
        validate_policy(&policy)?;
        let replacement = crate::sandbox::Replacement {
            template,
            template_ref,
            policy,
            keep: req.keep,
        };
        let sandbox = self
            .sandboxes
            .detached(move |sandboxes| async move {
                let manager = sandboxes.clone();
                sandboxes
                    .recreate(&id, replacement, move |running| async move {
                        let env = plan.env.clone().into_iter().collect();
                        manager
                            .set_kit(running.id(), kit, env, credentials, plan.selection.clone())
                            .await?;
                        crate::kit::provision(&manager, &running, &plan, crate::kit::Boot::Restart)
                            .await
                    })
                    .await
            })
            .await?;
        Ok(Response::new(redact_secrets(sandbox)))
    }

    async fn pause_sandbox(
        &self,
        req: Request<nodepb::NodeSandboxRef>,
    ) -> Result<Response<common::Sandbox>, Status> {
        self.sandboxes.admit()?;
        let id = req.into_inner().sandbox_id;
        let sandbox = self
            .sandboxes
            .detached(move |sandboxes| async move { sandboxes.pause(&id).await })
            .await?;
        Ok(Response::new(redact_secrets(sandbox)))
    }

    async fn resume_sandbox(
        &self,
        req: Request<nodepb::NodeSandboxRef>,
    ) -> Result<Response<common::Sandbox>, Status> {
        self.sandboxes.admit()?;
        let id = req.into_inner().sandbox_id;
        let sandbox = self
            .sandboxes
            .detached(move |sandboxes| async move { sandboxes.resume(&id).await })
            .await?;
        Ok(Response::new(redact_secrets(sandbox)))
    }

    async fn adopt_sandbox(
        &self,
        req: Request<nodepb::NodeAdoptRequest>,
    ) -> Result<Response<common::Sandbox>, Status> {
        self.sandboxes.admit()?;
        let req = req.into_inner();
        let record = req
            .record
            .ok_or_else(|| Status::invalid_argument("adopting needs the sandbox's record"))?;
        self.sandboxes.require_lessee(&record.lessee)?;
        let sandbox = self
            .sandboxes
            .detached(move |sandboxes| async move {
                sandboxes.adopt(record, req.node_id, req.generation).await
            })
            .await?;
        Ok(Response::new(redact_secrets(sandbox)))
    }

    async fn release_sandbox(
        &self,
        req: Request<nodepb::NodeSandboxRef>,
    ) -> Result<Response<common::Sandbox>, Status> {
        self.sandboxes.admit()?;
        let id = req.into_inner().sandbox_id;
        let sandbox = self
            .sandboxes
            .detached(move |sandboxes| async move { sandboxes.release(&id).await })
            .await?;
        Ok(Response::new(redact_secrets(sandbox)))
    }

    async fn list_stored_sandboxes(
        &self,
        _req: Request<nodepb::NodeListStoredRequest>,
    ) -> Result<Response<nodepb::NodeListStoredResponse>, Status> {
        Ok(Response::new(nodepb::NodeListStoredResponse {
            sandbox_ids: self.sandboxes.stored_ids().await?,
        }))
    }

    async fn purge_sandbox(
        &self,
        req: Request<nodepb::NodeSandboxRef>,
    ) -> Result<Response<nodepb::NodeDeleteResponse>, Status> {
        let id = req.into_inner().sandbox_id;
        self.sandboxes
            .detached(move |sandboxes| async move { sandboxes.purge(&id).await })
            .await?;
        Ok(Response::new(nodepb::NodeDeleteResponse {}))
    }

    async fn list_legacy_stored(
        &self,
        _req: Request<nodepb::NodeListStoredRequest>,
    ) -> Result<Response<nodepb::NodeLegacyStoredResponse>, Status> {
        Ok(Response::new(
            crate::migrate_0_2::layout::list(self.sandboxes.object_store()?).await?,
        ))
    }

    async fn get_console(
        &self,
        req: Request<api::GetConsoleRequest>,
    ) -> Result<Response<api::ConsoleLog>, Status> {
        let req = req.into_inner();
        Ok(Response::new(
            self.sandboxes
                .console(&req.sandbox_id, req.tail_bytes)
                .await?,
        ))
    }

    async fn list_sessions(
        &self,
        req: Request<nodepb::NodeSandboxRef>,
    ) -> Result<Response<api::ListSessionsResponse>, Status> {
        let sessions = self
            .sandboxes
            .list_sessions(&req.into_inner().sandbox_id)
            .await?;
        Ok(Response::new(api::ListSessionsResponse { sessions }))
    }

    /// Moves a sandbox's lifetime clocks and snapshot retention, held to the
    /// same rules a create is, since it is the same record and the same
    /// reapers read it.
    async fn update_lifetime(
        &self,
        req: Request<nodepb::NodeUpdateLifetimeRequest>,
    ) -> Result<Response<common::Sandbox>, Status> {
        let req = req.into_inner();
        let sandbox = self
            .sandboxes
            .update_lifetime(
                &req.sandbox_id,
                crate::sandbox::Lifetimes {
                    max_lifetime_secs: req.max_lifetime_secs,
                    idle_suspend_secs: req.idle_suspend_secs,
                    suspended_ttl_secs: req.suspended_ttl_secs,
                    snapshot_expiration_secs: req.snapshot_expiration_secs,
                    snapshot_keep_last: req.snapshot_keep_last,
                    is_evicted_snapshot_kept: req.is_evicted_snapshot_kept,
                    checkpoint_secs: req.checkpoint_secs,
                    is_memory_checkpointed: req.is_memory_checkpointed,
                },
                validate_retention,
            )
            .await?;
        Ok(Response::new(redact_secrets(sandbox)))
    }

    /// Reshapes a sandbox. Out-of-range values are refused outright, before
    /// anything changes; what the sandbox's state or hypervisor rules out is
    /// reported per field.
    async fn update_resources(
        &self,
        req: Request<nodepb::NodeUpdateResourcesRequest>,
    ) -> Result<Response<api::UpdateResourcesResponse>, Status> {
        let req = req.into_inner();
        let limits = crate::sandbox::LimitsUpdate {
            cpus: req.cpus,
            reserved_cpus: req.reserved_cpus,
            cpu_shares: req.cpu_shares,
            cpuset_cpus: req.cpuset_cpus.clone(),
            blkio_weight: req.blkio_weight,
        };
        if req.vcpus.is_none()
            && req.mem_mib.is_none()
            && req.disk_mib.is_none()
            && limits.is_empty()
        {
            return Err(Status::invalid_argument(
                "name at least one of vcpus, mem_mib, disk_mib, cpus, reserved_cpus, cpu_shares, \
                 cpuset_cpus and blkio_weight",
            ));
        }
        // Checked whole here, before anything changes; only the cap against
        // the vcpus the sandbox ends up with waits for the sandbox.
        burrow_common::cpu::validate(
            MAX_VCPUS,
            req.cpus.unwrap_or_default(),
            req.reserved_cpus.unwrap_or_default(),
            req.cpu_shares.unwrap_or_default(),
            req.cpuset_cpus.as_deref().unwrap_or_default(),
            req.blkio_weight.unwrap_or_default(),
            Some(crate::sandbox::node_cpus()),
        )
        .map_err(Status::invalid_argument)?;
        let nonzero = |name: &str, value: Option<u32>| match value {
            Some(0) => Err(Status::invalid_argument(format!("{name} must be above 0"))),
            _ => Ok(()),
        };
        nonzero("vcpus", req.vcpus)?;
        nonzero("mem_mib", req.mem_mib)?;
        nonzero("disk_mib", req.disk_mib)?;
        req.vcpus.map(vcpus).transpose()?;
        req.mem_mib.map(mem_mib).transpose()?;
        req.disk_mib.map(disk_mib).transpose()?;
        let id = req.sandbox_id.clone();
        let (mut sandbox, updated) = self
            .sandboxes
            .detached(move |sandboxes| async move {
                sandboxes
                    .update_machine(
                        &req.sandbox_id,
                        req.vcpus,
                        req.mem_mib,
                        req.disk_mib,
                        limits,
                        req.boot,
                    )
                    .await
            })
            .await?;
        if req.boot && sandbox.state == common::SandboxState::Stopped as i32 {
            sandbox = self.start(&id, BootKernel::Default).await?;
        }
        Ok(Response::new(api::UpdateResourcesResponse {
            sandbox: Some(redact_secrets(sandbox)),
            vcpus: updated.vcpus,
            mem_mib: updated.mem_mib,
            disk_mib: updated.disk_mib,
            filesystem_bytes: updated.filesystem_bytes,
            limits: updated.limits,
        }))
    }

    async fn update_bandwidth(
        &self,
        req: Request<api::UpdateBandwidthRequest>,
    ) -> Result<Response<api::UpdateBandwidthResponse>, Status> {
        let req = req.into_inner();
        if req.egress.is_none() && req.ingress.is_none() {
            return Err(Status::invalid_argument("name egress, ingress or both"));
        }
        let (sandbox, change) = self
            .sandboxes
            .update_bandwidth(
                &req.sandbox_id,
                common::BandwidthPolicy {
                    egress: req.egress,
                    ingress: req.ingress,
                },
            )
            .await?;
        Ok(Response::new(api::UpdateBandwidthResponse {
            sandbox: Some(redact_secrets(sandbox)),
            change: change as i32,
        }))
    }

    async fn update_disk_io(
        &self,
        req: Request<api::UpdateDiskIoRequest>,
    ) -> Result<Response<api::UpdateDiskIoResponse>, Status> {
        let req = req.into_inner();
        let Some(disk_io) = req
            .disk_io
            .filter(|policy| !crate::diskio::is_empty(policy))
        else {
            return Err(Status::invalid_argument(
                "name bytes_per_sec, burst_bytes, ops_per_sec or burst_ops",
            ));
        };
        let (sandbox, change) = self
            .sandboxes
            .update_disk_io(&req.sandbox_id, disk_io)
            .await?;
        Ok(Response::new(api::UpdateDiskIoResponse {
            sandbox: Some(redact_secrets(sandbox)),
            change: change as i32,
        }))
    }

    /// Builds a sandbox from another's state.
    ///
    /// A policy override is held to exactly the checks a create is: the child
    /// is a sandbox on this node like any other, and one created by a different
    /// call must not be able to carry a policy a create would have refused.
    #[tracing::instrument(
        skip_all,
        parent = &burrow_common::telemetry::propagation::remote(req.metadata())
    )]
    async fn fork_sandbox(
        &self,
        req: Request<nodepb::NodeForkRequest>,
    ) -> Result<Response<common::Sandbox>, Status> {
        self.sandboxes.admit()?;
        let req = req.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id is required"));
        }
        validate_sandbox_id("child_id", &req.child_id)?;
        if self.sandboxes.is_draining() {
            return Err(Status::failed_precondition("node is draining"));
        }
        if let Some(policy) = &req.policy {
            validate_policy(policy)?;
            self.sandboxes.require_checkpointable(policy)?;
        }
        let source = self.sandboxes.get(&req.sandbox_id).await?.record();
        let (inherited, lessee) = (source.node_labels, source.lessee);
        let mut sandbox = self
            .sandboxes
            .fork(
                &req.sandbox_id,
                req.child_id,
                req.policy,
                self.node_id(),
                req.name,
                crate::sandbox::SavedMemory {
                    is_required: req.is_memory_required,
                    ..Default::default()
                },
            )
            .await?;
        let mut node_labels = inherited;
        node_labels.extend(req.node_labels);
        if !node_labels.is_empty() {
            sandbox = self
                .sandboxes
                .set_node_labels(&sandbox.id, node_labels)
                .await?;
        }
        if !lessee.is_empty() {
            sandbox = self.sandboxes.set_lessee(&sandbox.id, lessee).await?;
        }
        Ok(Response::new(redact_secrets(sandbox)))
    }

    async fn attach_public_ip(
        &self,
        req: Request<nodepb::NodeAttachIpRequest>,
    ) -> Result<Response<common::Sandbox>, Status> {
        let req = req.into_inner();
        let ip = req
            .ip
            .ok_or_else(|| Status::invalid_argument("no address to attach"))?;
        let sandbox = self.sandboxes.attach_public_ip(&req.sandbox_id, ip).await?;
        Ok(Response::new(redact_secrets(sandbox)))
    }

    async fn detach_public_ip(
        &self,
        req: Request<nodepb::NodeDetachIpRequest>,
    ) -> Result<Response<common::Sandbox>, Status> {
        let req = req.into_inner();
        let sandbox = self
            .sandboxes
            .detach_public_ip(&req.sandbox_id, &req.address)
            .await?;
        Ok(Response::new(redact_secrets(sandbox)))
    }

    async fn get_sandbox_stats(
        &self,
        req: Request<nodepb::NodeSandboxRef>,
    ) -> Result<Response<api::SandboxStats>, Status> {
        let id = req.into_inner().sandbox_id;
        Ok(Response::new(self.sandboxes.sandbox_stats(&id).await?))
    }

    type WatchSandboxStatsStream = BoxStream<api::SandboxStats>;

    /// Ends once the sandbox is gone from this node, with its not-found.
    async fn watch_sandbox_stats(
        &self,
        req: Request<api::WatchSandboxStatsRequest>,
    ) -> Result<Response<Self::WatchSandboxStatsStream>, Status> {
        let req = req.into_inner();
        self.sandboxes.get(&req.sandbox_id).await?;
        let watch = self.sandboxes.watch_stats(&req.sandbox_id)?;
        let every = crate::sandbox::stats::interval(req.interval_ms);
        Ok(Response::new(Box::pin(watch.stream(every))))
    }

    /// Replaces a sandbox's tags.
    ///
    /// Validated exactly as a create's are: the same map reaches the same
    /// record and the same store either way.
    async fn update_tags(
        &self,
        req: Request<nodepb::NodeUpdateTagsRequest>,
    ) -> Result<Response<common::Sandbox>, Status> {
        let req = req.into_inner();
        burrow_common::tags::validate(&req.tags)?;
        let sandbox = self
            .sandboxes
            .update_tags(&req.sandbox_id, req.tags)
            .await?;
        Ok(Response::new(redact_secrets(sandbox)))
    }

    /// Replaces a sandbox's exec and file policies.
    ///
    /// A present section replaces that section wholesale; an absent one is
    /// left alone, so tightening one policy cannot re-open the other. The fs
    /// section is validated exactly as a create's is: the same scopes are
    /// matched by the same matcher either way.
    async fn update_access_policy(
        &self,
        req: Request<nodepb::NodeUpdateAccessRequest>,
    ) -> Result<Response<common::Sandbox>, Status> {
        let req = req.into_inner();
        if req.exec.is_none() && req.fs.is_none() {
            // Naming neither section changes nothing, which is far more likely
            // to be a caller who spelled a field wrong than an intent.
            return Err(Status::invalid_argument(
                "name exec, fs or both: a request with neither would change nothing",
            ));
        }
        if let Some(fs) = &req.fs {
            validate_fs_policy(fs)?;
        }
        let sandbox = self
            .sandboxes
            .update_access_policy(&req.sandbox_id, req.exec, req.fs)
            .await?;
        Ok(Response::new(redact_secrets(sandbox)))
    }

    /// Replaces a running sandbox's egress policy.
    ///
    /// Validated exactly as a create is: the same values reach the same
    /// nftables render and the same proxy table, so a policy that would be
    /// refused at creation must be refused here too.
    async fn update_network_policy(
        &self,
        req: Request<nodepb::NodeUpdateNetworkRequest>,
    ) -> Result<Response<common::Sandbox>, Status> {
        let req = req.into_inner();
        let network = req
            .network
            .ok_or_else(|| Status::invalid_argument("network is required"))?;
        validate_network_policy(&network)?;
        let sandbox = self
            .sandboxes
            .update_network_policy(&req.sandbox_id, network)
            .await?;
        Ok(Response::new(redact_secrets(sandbox)))
    }

    /// Replaces a sandbox's private network memberships, validated exactly as
    /// a create's are.
    async fn update_networks(
        &self,
        req: Request<api::UpdateNetworksRequest>,
    ) -> Result<Response<common::Sandbox>, Status> {
        let req = req.into_inner();
        for membership in &req.networks {
            validate_membership(membership)?;
        }
        let sandbox = self
            .sandboxes
            .update_networks(&req.sandbox_id, req.networks)
            .await?;
        Ok(Response::new(redact_secrets(sandbox)))
    }

    async fn set_network_members(
        &self,
        req: Request<nodepb::NodeNetworkMembersRequest>,
    ) -> Result<Response<nodepb::NodeNetworkMembersResponse>, Status> {
        let members = req
            .into_inner()
            .network_members
            .into_iter()
            .map(|entry| (entry.network, entry.members))
            .collect();
        self.sandboxes.set_remote_members(members).await;
        Ok(Response::new(nodepb::NodeNetworkMembersResponse {}))
    }

    type BuildTemplateStream = BoxStream<api::BuildLog>;

    async fn build_template(
        &self,
        req: Request<nodepb::NodeBuildRequest>,
    ) -> Result<Response<Self::BuildTemplateStream>, Status> {
        let req = req.into_inner();
        let build = req
            .build
            .ok_or_else(|| Status::invalid_argument("a build request names its build"))?;
        self.sandboxes.require_lessee(&build.lessee)?;
        // Bounded: a chatty build must not let log production outrun the
        // client reading it.
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let manager = self.sandboxes.clone();
        let data_dir = self.data_dir.clone();
        let node_id = self.node_id();
        let guest_binary = self.guest_binary.clone();
        let credentials = self
            .registry_credentials
            .for_build(req.registry_credentials);
        let insecure = self.insecure_registries.clone();
        tokio::spawn(async move {
            let announce = manager.clone();
            crate::template::build(
                manager,
                data_dir,
                node_id,
                build,
                guest_binary,
                credentials,
                insecure,
                tx,
            )
            .await;
            // A template nobody knows about cannot be placed on, and someone
            // who just built one is about to try using it.
            announce.announce_now();
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    async fn list_templates(
        &self,
        _req: Request<api::ListTemplatesRequest>,
    ) -> Result<Response<api::ListTemplatesResponse>, Status> {
        let mut templates = crate::template::list(&self.data_dir).await;
        let warm = self.sandboxes.warm_shapes().await;
        for template in &mut templates {
            template.warm_shapes = warm
                .iter()
                .filter(|shape| shape.build_digest == template.digest)
                .cloned()
                .collect();
        }
        Ok(Response::new(api::ListTemplatesResponse { templates }))
    }

    async fn delete_template(
        &self,
        req: Request<api::DeleteTemplateRequest>,
    ) -> Result<Response<api::DeleteTemplateResponse>, Status> {
        self.sandboxes.delete_build(&req.into_inner().name).await?;
        self.sandboxes.announce_now();
        Ok(Response::new(api::DeleteTemplateResponse {}))
    }

    async fn expose_port(
        &self,
        req: Request<api::ExposePortRequest>,
    ) -> Result<Response<api::PortMapping>, Status> {
        let req = req.into_inner();
        let mapping = self
            .sandboxes
            .expose_port(
                &req.sandbox_id,
                port_u16(req.guest_port)?,
                port_u16(req.host_port)?,
                if req.is_udp {
                    burrow_net::Protocol::Udp
                } else {
                    burrow_net::Protocol::Tcp
                },
            )
            .await?;
        // The node does not know which address callers reach it on, nor
        // whether an edge is serving; the orchestrator fills both in from its
        // own view of the fleet.
        Ok(Response::new(port_proto(req.sandbox_id, &mapping)))
    }

    async fn list_ports(
        &self,
        req: Request<nodepb::NodeSandboxRef>,
    ) -> Result<Response<api::ListPortsResponse>, Status> {
        let sandbox_id = req.into_inner().sandbox_id;
        let ports = self.sandboxes.list_ports(&sandbox_id).await;
        Ok(Response::new(api::ListPortsResponse {
            ports: ports
                .iter()
                .map(|port| port_proto(sandbox_id.clone(), port))
                .collect(),
        }))
    }

    async fn close_port(
        &self,
        req: Request<api::ClosePortRequest>,
    ) -> Result<Response<api::ClosePortResponse>, Status> {
        let req = req.into_inner();
        self.sandboxes
            .close_port(&req.sandbox_id, port_u16(req.host_port)?)
            .await?;
        Ok(Response::new(api::ClosePortResponse {}))
    }

    async fn share_sandbox(
        &self,
        req: Request<api::ShareRequest>,
    ) -> Result<Response<api::Share>, Status> {
        let req = req.into_inner();
        let ports = share_ports(&req.ports)?;
        let udp_ports = share_ports(&req.udp_ports)?;
        let info = self
            .sandboxes
            .share(
                &req.sandbox_id,
                crate::share::ShareShape {
                    ports,
                    allowed_clients: req.allowed_clients,
                    udp_ports,
                    is_all_udp_shared: req.is_all_udp,
                    is_ip_transparent: req.is_transparent_ip.unwrap_or(true),
                },
                req.is_rotating,
            )
            .await?;
        Ok(Response::new(share_proto(req.sandbox_id, info)))
    }

    async fn get_share(
        &self,
        req: Request<nodepb::NodeSandboxRef>,
    ) -> Result<Response<api::Share>, Status> {
        let sandbox_id = req.into_inner().sandbox_id;
        let info = self.sandboxes.get_share(&sandbox_id).await?;
        Ok(Response::new(share_proto(sandbox_id, info)))
    }

    async fn unshare_sandbox(
        &self,
        req: Request<nodepb::NodeSandboxRef>,
    ) -> Result<Response<api::UnshareResponse>, Status> {
        self.sandboxes.unshare(&req.into_inner().sandbox_id).await?;
        Ok(Response::new(api::UnshareResponse {}))
    }

    // What the orchestrator relays: the same handlers the Access service
    // calls, with no token user to bind them to.
    type ExecStream = BoxStream<api::ExecOutput>;

    async fn exec(
        &self,
        req: Request<tonic::Streaming<api::ExecInput>>,
    ) -> Result<Response<Self::ExecStream>, Status> {
        self.exec_stream(req.into_inner()).await.map(Response::new)
    }

    type AttachStream = BoxStream<api::ExecOutput>;

    async fn attach(
        &self,
        req: Request<tonic::Streaming<api::AttachInput>>,
    ) -> Result<Response<Self::AttachStream>, Status> {
        self.attach_stream(req.into_inner(), String::new())
            .await
            .map(Response::new)
    }

    type WatchStream = BoxStream<api::WatchEvent>;

    async fn watch(
        &self,
        req: Request<api::WatchRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        self.watch_as(req.into_inner(), String::new())
            .await
            .map(Response::new)
    }

    async fn fs(&self, req: Request<api::FsRequest>) -> Result<Response<api::FsResponse>, Status> {
        self.fs_as(req.into_inner(), String::new())
            .await
            .map(Response::new)
    }

    async fn revoke_access(
        &self,
        req: Request<nodepb::NodeRevokeAccessRequest>,
    ) -> Result<Response<api::RevokeAccessResponse>, Status> {
        let req = req.into_inner();
        let sandbox_id = req.sandbox_id;
        // The stamp first: a direct call racing this one either reads it, or
        // registered its session in time to be ended below. Sessions before
        // commands: a command noted after its session ended is killed there.
        let revoked_ms = self
            .sandboxes
            .revoke_access(&sandbox_id, req.revoked_at_ms)
            .await?;
        let ended = self.access_sessions.end_revoked(&sandbox_id, revoked_ms);
        let commands = self.access_sessions.take_revoked(&sandbox_id, revoked_ms);
        for command in &commands {
            crate::access::kill(self, &sandbox_id, command).await;
        }
        tracing::info!(
            sandbox = sandbox_id,
            revoked_ms,
            ended,
            killed = commands.len(),
            "access tokens revoked"
        );
        Ok(Response::new(api::RevokeAccessResponse {
            ended_sessions: ended as u32,
            revoked_at_ms: revoked_ms,
            killed_commands: commands.len() as u32,
        }))
    }

    async fn query_audit(
        &self,
        req: Request<api::AuditQuery>,
    ) -> Result<Response<nodepb::AuditPage>, Status> {
        let req = req.into_inner();
        let node_id = self.node_id();
        let rows = self
            .store
            .query_egress(&burrow_store::EgressFilter {
                sandbox_id: (!req.sandbox_id.is_empty()).then(|| req.sandbox_id.clone()),
                is_denied_only: req.is_denied_only,
                since_ms: (req.since_unix_ms != 0).then_some(req.since_unix_ms),
                limit: req.limit,
            })
            .await
            .map_err(|err| Status::internal(format!("reading audit: {err}")))?;

        Ok(Response::new(nodepb::AuditPage {
            events: rows
                .into_iter()
                .map(|r| api::AuditEvent {
                    at_unix_ms: r.at_ms,
                    sandbox_id: r.sandbox_id,
                    source_ip: r.source_ip,
                    destination: r.destination,
                    host: r.host,
                    port: r.port,
                    is_allowed: r.is_allowed,
                    reason: r.reason,
                    bytes_sent: r.bytes_sent as u64,
                    bytes_received: r.bytes_received as u64,
                    node_id: node_id.clone(),
                })
                .collect(),
        }))
    }

    /// Commands the sandbox has run.
    ///
    /// Held to the exec policy like exec itself: a sandbox nobody may run
    /// commands in is not one whose command history is readable either.
    async fn list_commands(
        &self,
        req: Request<api::ListCommandsRequest>,
    ) -> Result<Response<api::ListCommandsResponse>, Status> {
        let sandbox = self.sandboxes.get(&req.into_inner().sandbox_id).await?;
        check_exec(&sandbox.policy())?;
        let mut agent = sandbox.agent().await?;

        let resp = agent
            .list_commands(guestpb::ListCommandsRequest {})
            .await?
            .into_inner();
        Ok(Response::new(api::ListCommandsResponse {
            commands: resp
                .commands
                .into_iter()
                .take(MAX_REPORTED_COMMANDS)
                .map(|info| logged_info(&sandbox, info))
                .collect(),
        }))
    }

    async fn get_command(
        &self,
        req: Request<api::GetCommandRequest>,
    ) -> Result<Response<api::CommandInfo>, Status> {
        let req = req.into_inner();
        let command_id = check_command_id(&req.command_id)?;
        let sandbox = self.sandboxes.get(&req.sandbox_id).await?;
        check_exec(&sandbox.policy())?;
        let mut agent = sandbox.agent().await?;

        let info = agent
            .get_command(guestpb::GetCommandRequest { command_id })
            .await?
            .into_inner();
        Ok(Response::new(logged_info(&sandbox, info)))
    }

    /// Follows a command that is already running.
    ///
    /// The same permission as starting one: what comes back is the output of a
    /// command, and a sandbox that forbids exec must not hand it over.
    async fn signal_command(
        &self,
        req: Request<api::SignalCommandRequest>,
    ) -> Result<Response<api::SignalCommandResponse>, Status> {
        let req = req.into_inner();
        let command_id = check_command_id(&req.command_id)?;
        let sandbox = self.sandboxes.get(&req.sandbox_id).await?;
        check_exec(&sandbox.policy())?;
        let mut agent = sandbox.agent().await?;

        agent
            .signal_command(guestpb::SignalCommandRequest {
                command_id,
                signal: req.signal,
            })
            .await?;
        Ok(Response::new(api::SignalCommandResponse {}))
    }

    /// Held to the exec policy like the commands it removes.
    async fn prune_commands(
        &self,
        req: Request<api::PruneCommandsRequest>,
    ) -> Result<Response<api::PruneCommandsResponse>, Status> {
        let sandbox = self.sandboxes.get(&req.into_inner().sandbox_id).await?;
        check_exec(&sandbox.policy())?;
        let mut agent = sandbox.agent().await?;
        let pruned = agent
            .prune_commands(guestpb::PruneCommandsRequest {})
            .await?
            .into_inner();
        let freed = sandbox.logs.remove(&pruned.command_ids);
        Ok(Response::new(api::PruneCommandsResponse {
            removed: pruned.removed,
            freed_bytes: pruned.freed_bytes + freed,
        }))
    }

    /// Creates a guest user.
    ///
    /// Held to the exec policy: creating a user runs the guest's own `useradd`
    /// or `adduser`, so a sandbox that may not run commands may not create one
    /// through this door either.
    async fn create_user(
        &self,
        req: Request<api::CreateUserRequest>,
    ) -> Result<Response<api::CreateUserResponse>, Status> {
        let req = req.into_inner();
        check_user_name(&req.name)?;
        let sandbox = self.sandboxes.get(&req.sandbox_id).await?;
        check_exec(&sandbox.policy())?;
        let mut agent = sandbox.agent().await?;

        let resp = agent
            .create_user(guestpb::CreateUserRequest { name: req.name })
            .await?
            .into_inner();
        Ok(Response::new(api::CreateUserResponse {
            username: bounded(resp.username, MAX_NAME),
            uid: resp.uid,
            gid: resp.gid,
            home: bounded(resp.home, MAX_PATH),
        }))
    }

    /// Sets a guest account's password, generating one when none is given,
    /// which goes back once in the response and is never logged or kept.
    ///
    /// Held to the exec policy like CreateUser: a caller who may not run
    /// commands in the sandbox may not take over its accounts either.
    async fn set_password(
        &self,
        req: Request<api::SetPasswordRequest>,
    ) -> Result<Response<api::SetPasswordResponse>, Status> {
        let req = req.into_inner();
        if req.user.len() > MAX_NAME {
            return Err(Status::invalid_argument(format!(
                "user names are at most {MAX_NAME} bytes"
            )));
        }
        let sandbox = self.sandboxes.get(&req.sandbox_id).await?;
        check_exec(&sandbox.policy())?;
        let is_generated = req.password.is_empty();
        let password = match is_generated {
            true => crate::guestconn::generate_password()
                .map_err(|err| Status::internal(format!("generating a password: {err}")))?,
            false => req.password,
        };
        let mut agent = sandbox.agent().await?;
        let resp = agent
            .set_password(guestpb::SetPasswordRequest {
                user: req.user,
                password: password.clone(),
                is_created_if_missing: req.is_created_if_missing,
            })
            .await?
            .into_inner();
        tracing::info!(
            sandbox = sandbox.id(),
            user = resp.username,
            created = resp.is_created,
            "set a guest account's password"
        );
        Ok(Response::new(api::SetPasswordResponse {
            username: bounded(resp.username, MAX_NAME),
            password: if is_generated {
                password
            } else {
                String::new()
            },
            is_created: resp.is_created,
        }))
    }

    async fn create_group(
        &self,
        req: Request<api::CreateGroupRequest>,
    ) -> Result<Response<api::CreateGroupResponse>, Status> {
        let req = req.into_inner();
        check_user_name(&req.name)?;
        let sandbox = self.sandboxes.get(&req.sandbox_id).await?;
        check_exec(&sandbox.policy())?;
        let mut agent = sandbox.agent().await?;

        let resp = agent
            .create_group(guestpb::CreateGroupRequest { name: req.name })
            .await?
            .into_inner();
        Ok(Response::new(api::CreateGroupResponse {
            groupname: bounded(resp.groupname, MAX_NAME),
            gid: resp.gid,
            shared_dir: bounded(resp.shared_dir, MAX_PATH),
        }))
    }

    async fn add_user_to_group(
        &self,
        req: Request<api::GroupMembershipRequest>,
    ) -> Result<Response<api::GroupMembershipResponse>, Status> {
        let (user, group, mut agent) = self.membership(req.into_inner()).await?;
        agent
            .add_user_to_group(guestpb::GroupMembership { user, group })
            .await?;
        Ok(Response::new(api::GroupMembershipResponse {}))
    }

    async fn remove_user_from_group(
        &self,
        req: Request<api::GroupMembershipRequest>,
    ) -> Result<Response<api::GroupMembershipResponse>, Status> {
        let (user, group, mut agent) = self.membership(req.into_inner()).await?;
        agent
            .remove_user_from_group(guestpb::GroupMembership { user, group })
            .await?;
        Ok(Response::new(api::GroupMembershipResponse {}))
    }

    async fn delete_user(
        &self,
        req: Request<api::DeleteUserRequest>,
    ) -> Result<Response<api::DeleteUserResponse>, Status> {
        let req = req.into_inner();
        check_user_name(&req.name)?;
        let sandbox = self.sandboxes.get(&req.sandbox_id).await?;
        check_exec(&sandbox.policy())?;
        let mut agent = sandbox.agent().await?;

        let resp = agent
            .delete_user(guestpb::DeleteUserRequest {
                name: req.name,
                is_home_removed: req.is_home_removed,
            })
            .await?
            .into_inner();
        Ok(Response::new(api::DeleteUserResponse {
            home: bounded(resp.home, MAX_PATH),
            is_home_removed: resp.is_home_removed,
        }))
    }

    async fn delete_group(
        &self,
        req: Request<api::DeleteGroupRequest>,
    ) -> Result<Response<api::DeleteGroupResponse>, Status> {
        let req = req.into_inner();
        check_user_name(&req.name)?;
        let sandbox = self.sandboxes.get(&req.sandbox_id).await?;
        check_exec(&sandbox.policy())?;
        let mut agent = sandbox.agent().await?;

        let resp = agent
            .delete_group(guestpb::DeleteGroupRequest {
                name: req.name,
                is_shared_dir_removed: req.is_shared_dir_removed,
            })
            .await?
            .into_inner();
        Ok(Response::new(api::DeleteGroupResponse {
            shared_dir: bounded(resp.shared_dir, MAX_PATH),
            is_shared_dir_removed: resp.is_shared_dir_removed,
        }))
    }
}

/// Ceilings on what the guest is allowed to say about its own commands.
///
/// Everything a guest reports is untrusted: the sandbox is the thing the
/// boundary exists to contain, and an agent that has been replaced could answer
/// a listing with megabytes of argv or a command id carrying anything at all.
/// These are applied to what comes back, not just to what goes in.
const MAX_REPORTED_COMMANDS: usize = 256;
const MAX_COMMAND_ID: usize = 64;
const MAX_ARGV: usize = 64;
const MAX_ARG: usize = 4096;
const MAX_NAME: usize = 32;
const MAX_PATH: usize = 4096;

/// Checks a command id before it is sent to a guest.
///
/// The agent mints these, so the shape is known; a caller's string is not, and
/// it is about to be looked up in the guest's registry.
fn check_command_id(id: &str) -> Result<String, Status> {
    let ok = (1..=MAX_COMMAND_ID).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !ok {
        return Err(Status::invalid_argument(format!(
            "command id {id:?} may be at most {MAX_COMMAND_ID} characters of letters, \
             digits, '_' and '-'"
        )));
    }
    Ok(id.to_string())
}

/// Checks a user or group name, exactly as the guest agent does.
///
/// POSIX portable: `[a-z_][a-z0-9_-]*`, at most 32. The name reaches an argv in
/// the guest, so it is refused at the door rather than escaped later.
/// A product key in the shape Windows takes, and a KMS host that is a host
/// name or address with an optional port, checked before a sandbox is made
/// for them.
#[allow(clippy::result_large_err)]
fn validate_activation(activation: &nodepb::NodeActivation) -> Result<(), Status> {
    let groups: Vec<&str> = activation.product_key.split('-').collect();
    let is_key = groups.len() == 5
        && groups
            .iter()
            .all(|group| group.len() == 5 && group.bytes().all(|b| b.is_ascii_alphanumeric()));
    if !activation.product_key.is_empty() && !is_key {
        return Err(Status::invalid_argument(
            "the product key is not five groups of five letters and digits",
        ));
    }
    let host = &activation.kms_host;
    let is_host = (1..=255).contains(&host.len())
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b));
    if !host.is_empty() && !is_host {
        return Err(Status::invalid_argument(format!(
            "{host:?} is not a KMS host: a host name or address, and an optional port"
        )));
    }
    if activation.product_key.is_empty() && host.is_empty() {
        return Err(Status::invalid_argument(
            "an activation names a product key, a KMS host, or both",
        ));
    }
    Ok(())
}

fn check_user_name(name: &str) -> Result<(), Status> {
    let mut chars = name.chars();
    let ok = (1..=MAX_NAME).contains(&name.len())
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if !ok {
        return Err(Status::invalid_argument(format!(
            "name {name:?} must be 1-{MAX_NAME} characters matching [a-z_][a-z0-9_-]*"
        )));
    }
    Ok(())
}

/// An exec's user is what a container runtime accepts for `USER`: a name or
/// uid, optionally with a group or gid after a colon.
fn check_exec_user(user: &str) -> Result<(), Status> {
    let (user, group) = user.split_once(':').unwrap_or((user, ""));
    for part in [user, group] {
        if !part.is_empty() && part.parse::<u32>().is_err() {
            check_user_name(part)?;
        }
    }
    if user.is_empty() {
        return Err(Status::invalid_argument("an exec user names a user"));
    }
    Ok(())
}

/// Trims a string a guest reported to something a client can be handed.
pub(crate) fn bounded(mut value: String, max: usize) -> String {
    value.retain(|c| !c.is_control());
    // On a char boundary, so a multi-byte character is never cut in half.
    if value.len() > max {
        let cut = (0..=max).rev().find(|i| value.is_char_boundary(*i));
        value.truncate(cut.unwrap_or(0));
    }
    value
}

/// Maps a guest's report of one command onto the public shape, bounding every
/// field the guest chose the size of.
/// A command as the guest reports it, with the output the node holds for it.
/// An agent that keeps its own output says how much; one that feeds it here
/// says nothing.
fn logged_info(sandbox: &RunningSandbox, info: guestpb::CommandInfo) -> api::CommandInfo {
    let mut info = command_info(info);
    if info.buffered_bytes == 0 {
        info.buffered_bytes = sandbox.logs.held_bytes(&info.command_id);
    }
    info
}

fn command_info(info: guestpb::CommandInfo) -> api::CommandInfo {
    api::CommandInfo {
        command_id: bounded(info.command_id, MAX_COMMAND_ID),
        cmd: info
            .cmd
            .into_iter()
            .take(MAX_ARGV)
            .map(|arg| bounded(arg, MAX_ARG))
            .collect(),
        user: bounded(info.user, MAX_NAME),
        state: match guestpb::CommandState::try_from(info.state).unwrap_or_default() {
            guestpb::CommandState::Running => api::CommandState::Running,
            guestpb::CommandState::Exited => api::CommandState::Exited,
            guestpb::CommandState::Unspecified => api::CommandState::Unspecified,
        } as i32,
        exit_code: info.exit_code,
        started_at_unix_ms: info.started_at_unix_ms,
        ended_at_unix_ms: info.ended_at_unix_ms,
        buffered_bytes: info.buffered_bytes,
        exit_signal: info.exit_signal,
        output_bytes: info.output_bytes,
    }
}

/// The most path scopes one policy may carry.
///
/// Every scope is walked on every file call, and a caller with an unbounded
/// list would be writing the node's own per-request cost.
const MAX_PATH_SCOPES: usize = 16;

/// Splits a guest path into the components a scope is matched on.
///
/// Component-wise rather than on the raw string, or the scope `/data` would
/// admit `/database`. `..` is refused outright rather than resolved: what it
/// means depends on symlinks only the guest can see, and a scope that can be
/// climbed out of is not a scope.
fn path_components(path: &str) -> Result<Vec<&str>, Status> {
    if !path.starts_with('/') {
        return Err(Status::permission_denied(format!(
            "path {path:?} must be absolute: this sandbox confines file access to path scopes"
        )));
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => continue,
            ".." => {
                return Err(Status::permission_denied(format!(
                    "path {path:?} contains a '..' component"
                )));
            }
            part => parts.push(part),
        }
    }
    Ok(parts)
}

/// Confines a path to one of the policy's scopes. No scopes means the whole fs.
fn within_scopes(scopes: &[String], path: &str) -> Result<(), Status> {
    if scopes.is_empty() {
        return Ok(());
    }
    let wanted = path_components(path)?;
    for scope in scopes {
        // A scope is validated at create; a malformed one is refused here
        // rather than read as matching nothing or everything.
        let scope = path_components(scope)?;
        if wanted.len() >= scope.len() && wanted[..scope.len()] == scope[..] {
            return Ok(());
        }
    }
    Err(Status::permission_denied(format!(
        "path {path:?} is outside this sandbox's path scopes"
    )))
}

/// An absent section allows everything, which is what every sandbox created
/// before these policies were enforced carries.
fn check_exec(policy: &common::Policy) -> Result<(), Status> {
    match &policy.exec {
        Some(exec) if !exec.is_exec_allowed => Err(Status::permission_denied(
            "this sandbox's policy does not allow exec",
        )),
        _ => Ok(()),
    }
}

/// Checks an upload's destination and returns the cap on its size, 0 for none.
fn check_upload(policy: &common::Policy, path: &str) -> Result<u64, Status> {
    let Some(fs) = &policy.fs else {
        return Ok(0);
    };
    if !fs.is_upload_allowed {
        return Err(Status::permission_denied(
            "this sandbox's policy does not allow uploads",
        ));
    }
    within_scopes(&fs.path_scopes, path)?;
    Ok(fs.max_upload_bytes)
}

fn check_download(policy: &common::Policy, path: &str) -> Result<(), Status> {
    let Some(fs) = &policy.fs else {
        return Ok(());
    };
    if !fs.is_download_allowed {
        return Err(Status::permission_denied(
            "this sandbox's policy does not allow downloads",
        ));
    }
    within_scopes(&fs.path_scopes, path)
}

/// Calls that read a path without carrying its contents out: a listing, a watch.
///
/// The scopes apply, but `is_download_allowed` does not: a listing is not the file.
fn check_read_path(policy: &common::Policy, path: &str) -> Result<(), Status> {
    match &policy.fs {
        Some(fs) => within_scopes(&fs.path_scopes, path),
        None => Ok(()),
    }
}

/// What an Fs call needs of the policy at one path.
#[derive(Clone, Copy)]
enum FsNeed {
    /// Its name or tags, held to the scopes as a listing is.
    Look,
    /// Its contents, which leave the sandbox, as a download's do.
    Read,
    /// To change it, as an upload does.
    Write,
}

/// O_WRONLY, O_RDWR, O_CREAT, O_TRUNC and O_APPEND, in the Linux values FsOpen
/// carries: an open with any of them can change the file.
const OPEN_WRITE_FLAGS: u32 = 0o1 | 0o2 | 0o100 | 0o1000 | 0o2000;

/// Every path an Fs op names. A symlink's target is not among them: it is only
/// stored, and whatever later follows the link is checked where it lands.
fn fs_paths(op: &api::fs_request::Op) -> Vec<(&str, FsNeed)> {
    use api::fs_request::Op;
    match op {
        Op::Stat(stat) => vec![(stat.path.as_str(), FsNeed::Look)],
        Op::ReadDir(dir) => vec![(dir.path.as_str(), FsNeed::Look)],
        Op::Mkdir(mkdir) => vec![(mkdir.path.as_str(), FsNeed::Write)],
        Op::Remove(rm) => vec![(rm.path.as_str(), FsNeed::Write)],
        Op::Rename(rename) => vec![
            (rename.src.as_str(), FsNeed::Write),
            (rename.dst.as_str(), FsNeed::Write),
        ],
        // A copy stays in the sandbox, so its source is held to the scopes
        // without needing downloads.
        Op::Copy(copy) => vec![
            (copy.src.as_str(), FsNeed::Look),
            (copy.dst.as_str(), FsNeed::Write),
        ],
        Op::Chmod(chmod) => vec![(chmod.path.as_str(), FsNeed::Write)],
        Op::Chown(chown) => vec![(chown.path.as_str(), FsNeed::Write)],
        Op::Utimes(utimes) => vec![(utimes.path.as_str(), FsNeed::Write)],
        Op::Truncate(truncate) => vec![(truncate.path.as_str(), FsNeed::Write)],
        Op::Symlink(symlink) => vec![(symlink.path.as_str(), FsNeed::Write)],
        Op::Link(link) => vec![
            (link.existing.as_str(), FsNeed::Write),
            (link.path.as_str(), FsNeed::Write),
        ],
        Op::Readlink(readlink) => vec![(readlink.path.as_str(), FsNeed::Look)],
        Op::Realpath(realpath) => vec![(realpath.path.as_str(), FsNeed::Look)],
        Op::Access(access) => vec![(access.path.as_str(), FsNeed::Look)],
        Op::Mkdtemp(mkdtemp) => vec![(mkdtemp.prefix.as_str(), FsNeed::Write)],
        Op::Open(open) if open.flags & OPEN_WRITE_FLAGS != 0 => {
            vec![(open.path.as_str(), FsNeed::Write)]
        }
        Op::Open(open) => vec![(open.path.as_str(), FsNeed::Read)],
        Op::Read(_)
        | Op::Write(_)
        | Op::Fstat(_)
        | Op::Ftruncate(_)
        | Op::Fsync(_)
        | Op::Close(_) => Vec::new(),
    }
}

/// Whether an Fs call changes anything, which is what the Access service's
/// `files:write` covers. A request with no op is refused further in.
pub(crate) fn fs_is_write(req: &api::FsRequest) -> bool {
    use api::fs_request::Op;
    match &req.op {
        Some(Op::Write(_) | Op::Ftruncate(_) | Op::Fsync(_)) => true,
        Some(op) => fs_paths(op)
            .iter()
            .any(|(_, need)| matches!(need, FsNeed::Write)),
        None => false,
    }
}

/// Who an Fs call acts as. `token` is an Access token's user, which binds the
/// caller to it; without one, the request names its own.
fn fs_caller(token: String, requested: String) -> Result<String, Status> {
    if token.is_empty() {
        return Ok(requested);
    }
    if !requested.is_empty() && requested != token {
        return Err(Status::permission_denied(format!(
            "this token acts as {token}, not {requested}"
        )));
    }
    Ok(token)
}

/// A policy refusal as the reply the guest gives for its own scope check, so a
/// caller sees one EACCES whichever of the two said no. Anything else stays
/// the call's error.
fn fs_refused(req: &api::FsRequest, status: Status) -> Result<api::FsResponse, Status> {
    if status.code() != tonic::Code::PermissionDenied {
        return Err(status);
    }
    let guest_req: guestpb::FsRequest = transcode(req)?;
    let (syscall, path, dest) = guest_req
        .op
        .as_ref()
        .map_or(("", "", ""), |op| op.describe());
    Ok(api::FsResponse {
        result: Some(api::fs_response::Result::Error(api::FsError {
            code: "EACCES".into(),
            errno: 13,
            syscall: syscall.into(),
            path: path.into(),
            dest: dest.into(),
        })),
    })
}

/// Refuses a read or write past what one call carries, which the agent would
/// answer with no more than EINVAL.
fn check_fs_size(op: &api::fs_request::Op) -> Result<(), Status> {
    use api::fs_request::Op;
    let len = match op {
        Op::Read(read) => read.length as usize,
        Op::Write(write) => write.data.len(),
        _ => return Ok(()),
    };
    if len > burrow_proto::MAX_FILE_CHUNK {
        return Err(Status::invalid_argument(format!(
            "an Fs read or write carries at most {} bytes (4 MiB), not {len}; split it into \
             several calls",
            burrow_proto::MAX_FILE_CHUNK
        )));
    }
    Ok(())
}

/// A call on an open handle names no path; its open was checked at its own.
/// What is left is the policy's coarse permission, which may have changed
/// since. fstat and close need nothing: neither reads nor changes the file.
fn check_fs_handle(policy: &common::Policy, op: &api::fs_request::Op) -> Result<(), Status> {
    use api::fs_request::Op;
    let Some(fs) = &policy.fs else {
        return Ok(());
    };
    match op {
        Op::Read(_) if !fs.is_download_allowed => Err(Status::permission_denied(
            "this sandbox's policy does not allow downloads",
        )),
        Op::Write(_) | Op::Ftruncate(_) | Op::Fsync(_) if !fs.is_upload_allowed => Err(
            Status::permission_denied("this sandbox's policy does not allow uploads"),
        ),
        _ => Ok(()),
    }
}

/// The guest's Fs messages are the API's field for field, less sandbox_id, so
/// they are carried across by their encoding rather than a field at a time.
fn transcode<A: prost::Message, B: prost::Message + Default>(from: &A) -> Result<B, Status> {
    B::decode(from.encode_to_vec().as_slice())
        .map_err(|err| Status::internal(format!("translating an Fs message: {err}")))
}

fn port_proto(sandbox_id: String, port: &burrow_net::PortMap) -> api::PortMapping {
    api::PortMapping {
        sandbox_id,
        guest_port: u32::from(port.guest_port),
        host_port: u32::from(port.host_port),
        is_udp: port.protocol == burrow_net::Protocol::Udp,
        host_address: String::new(),
        edge_url: String::new(),
    }
}

fn share_ports(ports: &[u32]) -> Result<Vec<u16>, Status> {
    let ports = ports
        .iter()
        .map(|p| port_u16(*p))
        .collect::<Result<Vec<_>, _>>()?;
    if ports.contains(&0) {
        return Err(Status::invalid_argument("port 0 cannot be shared"));
    }
    Ok(ports)
}

fn share_proto(sandbox_id: String, info: crate::share::ShareInfo) -> api::Share {
    api::Share {
        sandbox_id,
        address: info.address,
        ports: info.spec.ports.iter().map(|p| u32::from(*p)).collect(),
        allowed_clients: info.spec.allowed_clients,
        created_at_unix_ms: info.spec.created_at_ms,
        udp_ports: info.spec.udp_ports.iter().map(|p| u32::from(*p)).collect(),
        is_all_udp: info.spec.is_all_udp_shared,
        is_transparent_ip: info.is_ip_transparent,
    }
}

fn port_u16(value: u32) -> Result<u16, Status> {
    u16::try_from(value).map_err(|_| Status::invalid_argument(format!("port {value} out of range")))
}

/// Ceilings on what a caller may ask a warm build for.
///
/// Firecracker is handed these verbatim, and each distinct memory size becomes
/// its own disk-resident snapshot, so an unbounded `mem_mib` is both a
/// four-terabyte allocation request and a way to fill the node's disk.
pub(crate) const MAX_VCPUS: u32 = 64;
const MAX_MEM_MIB: u32 = 262_144;
const MIN_MEM_MIB: u32 = 128;
const MAX_DISK_MIB: u32 = 4_194_304;

fn vcpus(requested: u32) -> Result<u32, Status> {
    match requested {
        0 => Ok(1),
        n if n <= MAX_VCPUS => Ok(n),
        n => Err(Status::invalid_argument(format!(
            "vcpus {n} out of range (1..={MAX_VCPUS})"
        ))),
    }
}

fn mem_mib(requested: u32) -> Result<u32, Status> {
    match requested {
        0 => Ok(512),
        n if (MIN_MEM_MIB..=MAX_MEM_MIB).contains(&n) => Ok(n),
        n => Err(Status::invalid_argument(format!(
            "mem_mib {n} out of range ({MIN_MEM_MIB}..={MAX_MEM_MIB})"
        ))),
    }
}

/// A growth limit as asked for, 0 being the node's default: at least the
/// memory, and at most what this node lets a sandbox grow to.
fn max_mem_mib(mem_mib: u32, requested: u32) -> Result<u32, Status> {
    let cap = crate::sandbox::memory_hotplug_max().max(mem_mib);
    match requested {
        0 => Ok(0),
        n if n < mem_mib => Err(Status::invalid_argument(format!(
            "max_mem_mib {n} is less than mem_mib {mem_mib}"
        ))),
        n if n > cap => Err(Status::invalid_argument(format!(
            "max_mem_mib {n} is more than this node lets a sandbox grow to, {cap} MiB"
        ))),
        n => Ok(n),
    }
}

/// A vCPU ceiling as asked for, 0 being the node's default: at least the
/// vCPUs, and at most what any sandbox may have.
fn max_vcpus(vcpus: u32, requested: u32) -> Result<u32, Status> {
    match requested {
        0 => Ok(0),
        n if n < vcpus => Err(Status::invalid_argument(format!(
            "max_vcpus {n} is less than vcpus {vcpus}"
        ))),
        n if n > MAX_VCPUS => Err(Status::invalid_argument(format!(
            "max_vcpus {n} out of range (1..={MAX_VCPUS})"
        ))),
        n => Ok(n),
    }
}

/// A disk size as asked for, 0 being the template's image plus headroom,
/// which only the template can say.
fn disk_mib(requested: u32) -> Result<u32, Status> {
    match requested {
        n if n <= MAX_DISK_MIB => Ok(n),
        n => Err(Status::invalid_argument(format!(
            "disk_mib {n} out of range (1..={MAX_DISK_MIB})"
        ))),
    }
}

/// The shape and disk size a warm build for `resources` uses.
///
/// One place every automatic build goes through, so a template warmed as it
/// lands and one warmed for a shape a create asked for agree on what an unset
/// value means.
pub(crate) fn warm_request(
    resources: &common::ResourcePolicy,
) -> Result<crate::warm::Shape, Status> {
    Ok(crate::warm::Shape {
        vcpus: vcpus(resources.vcpus)?,
        mem_mib: mem_mib(resources.mem_mib)?,
        disk_mib: disk_mib(resources.disk_mib)?,
        max_mem_mib: resources.max_mem_mib,
        max_vcpus: max_vcpus(vcpus(resources.vcpus)?, resources.max_vcpus)?,
    }
    .resolved())
}

/// Checks an id that is about to become a sandbox's workdir name, cgroup name
/// and jail chroot directory, before anything is created under it.
///
/// The orchestrator already validates a sandbox id before it reaches a node,
/// but this API accepts whatever id it is handed rather than deriving one
/// itself. An id like `../../etc` becomes a path this sandbox's own workdir
/// setup will `remove_dir_all` and recreate, so it gets the same charset and
/// length the orchestrator already holds a caller-chosen sandbox id to.
pub(crate) fn validate_sandbox_id(field: &str, id: &str) -> Result<(), Status> {
    if id.is_empty() {
        return Err(Status::invalid_argument(format!("{field} is required")));
    }
    if id.len() > 63 {
        return Err(Status::invalid_argument(format!(
            "{field} may be at most 63 bytes"
        )));
    }
    let ok = id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !id.starts_with('.');
    if !ok {
        return Err(Status::invalid_argument(format!(
            "{field} may contain only letters, digits, '-', '_', '.' and may not start with '.'"
        )));
    }
    Ok(())
}

/// Checks a whole caller-supplied policy before anything is allocated for it.
///
/// Shared by create and fork so one call cannot give a sandbox a policy the
/// other would have refused. Values flow through unchanged, 0 still meaning
/// "the manager's default"; only out-of-range requests are refused.
fn validate_policy(policy: &common::Policy) -> Result<(), Status> {
    // These are rendered into the node's shared nftables ruleset, where one bad
    // entry breaks every sandbox on the host.
    if let Some(network) = &policy.network {
        validate_network_policy(network)?;
    }
    for membership in &policy.networks {
        validate_membership(membership)?;
    }
    // Same ceilings as warm builds: firecracker is handed these verbatim.
    if let Some(resources) = &policy.resources {
        max_vcpus(vcpus(resources.vcpus)?, resources.max_vcpus)?;
        max_mem_mib(mem_mib(resources.mem_mib)?, resources.max_mem_mib)?;
        disk_mib(resources.disk_mib)?;
        burrow_common::cpu::validate(
            resources.vcpus,
            resources.cpus,
            resources.reserved_cpus,
            resources.cpu_shares,
            &resources.cpuset_cpus,
            resources.blkio_weight,
            Some(crate::sandbox::node_cpus()),
        )
        .map_err(Status::invalid_argument)?;
    }
    if let Some(snapshots) = &policy.snapshots {
        validate_retention(snapshots)?;
    }
    if let Some(fs) = &policy.fs {
        validate_fs_policy(fs)?;
    }
    Ok(())
}

/// A private-network membership's ports, which every node holding one of its
/// peers renders. One the ruleset could not hold would admit nothing there.
fn validate_membership(membership: &common::NetworkMembership) -> Result<(), Status> {
    let max = burrow_net::policy::MAX_MEMBER_INGRESS_PORTS;
    if membership.ingress_ports.len() > max {
        return Err(Status::invalid_argument(format!(
            "at most {max} ingress_ports on network {:?} ({} given)",
            membership.network,
            membership.ingress_ports.len()
        )));
    }
    if let Some(port) = membership
        .ingress_ports
        .iter()
        .find(|port| !(1..=65535).contains(*port))
    {
        return Err(Status::invalid_argument(format!(
            "ingress_ports entry {port} on network {:?} out of range (1..=65535)",
            membership.network
        )));
    }
    Ok(())
}

/// The snapshot retention a policy asks for, on a create and on a lifetimes
/// update alike.
fn validate_retention(snapshots: &common::SnapshotPolicy) -> Result<(), Status> {
    // Every retained snapshot is a memory image plus a disk on this node, so
    // how deep a caller may ask to keep is bounded here rather than discovered
    // when the disk fills.
    if snapshots.keep_last > crate::snapshot::MAX_KEEP_LAST {
        return Err(Status::invalid_argument(format!(
            "snapshots.keep_last {} out of range (1..={}; 0 is unlimited)",
            snapshots.keep_last,
            crate::snapshot::MAX_KEEP_LAST
        )));
    }
    // Keeping what retention evicted only bounds anything if the evicted
    // snapshot expires on its own. Refused rather than accepted as a policy
    // that says "bound this" and then keeps every snapshot forever.
    if snapshots.is_evicted_kept {
        if snapshots.keep_last == 0 {
            return Err(Status::invalid_argument(
                "snapshots.is_evicted_kept needs keep_last: nothing is evicted without it",
            ));
        }
        if snapshots.expiration_secs == 0 {
            return Err(Status::invalid_argument(
                "snapshots.is_evicted_kept needs expiration_secs: an evicted snapshot with no expiry is never reclaimed",
            ));
        }
    }
    Ok(())
}

/// Checks the scopes a caller wants file access confined to.
///
/// A scope is what every later path is measured against, so one that can never
/// match, being relative or carrying a `..` the matcher refuses on sight, is a
/// confinement the caller believes is in force and is not.
fn validate_fs_policy(fs: &common::FsPolicy) -> Result<(), Status> {
    if fs.path_scopes.len() > MAX_PATH_SCOPES {
        return Err(Status::invalid_argument(format!(
            "at most {MAX_PATH_SCOPES} path_scopes ({} given)",
            fs.path_scopes.len()
        )));
    }
    for scope in &fs.path_scopes {
        if !scope.starts_with('/')
            || scope.split('/').any(|part| part == "..")
            || scope.chars().any(|c| c.is_control())
        {
            return Err(Status::invalid_argument(format!(
                "path_scopes entry {scope:?} must be an absolute path without '..'"
            )));
        }
    }
    Ok(())
}

/// Checks a caller-supplied network policy before anything renders it.
///
/// Most of these fields end up in this node's nftables ruleset. A port outside
/// u16, or a CIDR carrying anything but digits, dots and a prefix, would fail
/// the whole re-render and take every other sandbox's rules with it, or worse
/// smuggle nft syntax into the script. Injected headers are the same problem
/// one layer up: a name or value carrying CRLF would forge header lines in
/// every request the proxy rewrites.
fn validate_network_policy(policy: &common::NetworkPolicy) -> Result<(), Status> {
    for port in &policy.allow_ports {
        if !(1..=65535).contains(port) {
            return Err(Status::invalid_argument(format!(
                "allow_ports entry {port} out of range (1..=65535)"
            )));
        }
    }
    for cidr in &policy.allow_cidrs {
        if !is_ipv4_cidr(cidr) {
            return Err(Status::invalid_argument(format!(
                "allow_cidrs entry {cidr:?} is not an IPv4 CIDR"
            )));
        }
    }
    // Either family: a denial has to be able to say something about IPv6,
    // which open mode forwards, or an IPv4 list is a list v6 walks around.
    for cidr in &policy.deny_cidrs {
        if !is_ip_cidr(cidr) {
            return Err(Status::invalid_argument(format!(
                "deny_cidrs entry {cidr:?} is not an IPv4 or IPv6 CIDR"
            )));
        }
    }
    if policy.deny_ports.len() > burrow_net::policy::MAX_PORT_DENIALS {
        return Err(Status::invalid_argument(format!(
            "at most {} deny_ports entries ({} given)",
            burrow_net::policy::MAX_PORT_DENIALS,
            policy.deny_ports.len()
        )));
    }
    for rule in &policy.deny_ports {
        validate_port_rule(rule).map_err(Status::invalid_argument)?;
    }
    if policy.ingress.len() > burrow_net::policy::MAX_INGRESS_RULES {
        return Err(Status::invalid_argument(format!(
            "at most {} ingress rules ({} given)",
            burrow_net::policy::MAX_INGRESS_RULES,
            policy.ingress.len()
        )));
    }
    for rule in &policy.ingress {
        validate_ingress_rule(rule).map_err(Status::invalid_argument)?;
    }
    for domain in &policy.deny_domains {
        if !is_host_glob(domain) {
            return Err(Status::invalid_argument(format!(
                "deny_domains entry {domain:?} is not a domain glob"
            )));
        }
    }

    // Inspection happens in the egress proxy. Allowlist mode redirects all of
    // its web traffic there, open mode the HTTPS to the hosts its rules name,
    // and none mode has nothing to inspect: there it is a promise the
    // boundary cannot keep, which is worse than refusing it.
    let is_open = policy.mode == common::NetworkMode::Open as i32;
    if policy.is_tls_inspected && policy.mode != common::NetworkMode::Allowlist as i32 && !is_open {
        return Err(Status::invalid_argument(
            "inspect_tls requires the allowlist or open network mode",
        ));
    }
    // In open mode a rule's domain is also the set of hosts redirected to the
    // proxy, matched against the name each lookup asks for. A glob there would
    // have the node inspect hosts nobody wrote down, so it names one host.
    if is_open {
        for rule in &policy.rules {
            if !is_exact_host(&rule.domain) {
                return Err(Status::invalid_argument(format!(
                    "in open mode a rule's domain names the one host whose TLS is inspected, \
                     so it must be an exact host name, not {:?}",
                    rule.domain
                )));
            }
        }
        if !policy.http_rules.is_empty() {
            return Err(Status::invalid_argument(
                "http_rules are not supported in open mode: they bound what a host may carry, \
                 and open mode bounds nothing",
            ));
        }
    }
    if !policy.rules.is_empty() && !policy.is_tls_inspected {
        return Err(Status::invalid_argument(
            "rules require inspect_tls: the proxy must terminate TLS to read a request at all",
        ));
    }
    if policy.rules.len() > proxypolicy::MAX_RULES {
        return Err(Status::invalid_argument(format!(
            "at most {} rules ({} given)",
            proxypolicy::MAX_RULES,
            policy.rules.len()
        )));
    }
    for rule in &policy.rules {
        compile_rule(rule).map_err(Status::invalid_argument)?;
    }
    if !policy.http_rules.is_empty() && !policy.is_tls_inspected {
        return Err(Status::invalid_argument(
            "http_rules require inspect_tls: the proxy must terminate TLS to read a request at all",
        ));
    }
    if policy.http_rules.len() > MAX_HTTP_RULES {
        return Err(Status::invalid_argument(format!(
            "at most {MAX_HTTP_RULES} http rules ({} given)",
            policy.http_rules.len()
        )));
    }
    for rule in &policy.http_rules {
        validate_http_rule(rule).map_err(Status::invalid_argument)?;
    }
    Ok(())
}

/// Checks one `deny_ports` entry. Everything here reaches the ruleset, so an
/// entry nftables would reject is refused now rather than failing the node's
/// next render.
fn validate_port_rule(rule: &common::PortRule) -> Result<(), String> {
    if common::PortProtocol::try_from(rule.protocol).is_err() {
        return Err(format!(
            "deny_ports protocol {} is not tcp, udp or unspecified (both)",
            rule.protocol
        ));
    }
    if !(1..=65535).contains(&rule.port) {
        return Err(format!(
            "deny_ports port {} out of range (1..=65535)",
            rule.port
        ));
    }
    if rule.port_end != 0 && !(rule.port..=65535).contains(&rule.port_end) {
        return Err(format!(
            "deny_ports port_end {} must be 0 or between port {} and 65535",
            rule.port_end, rule.port
        ));
    }
    if rule.cidrs.len() > burrow_net::policy::MAX_PORT_DENIAL_CIDRS {
        return Err(format!(
            "at most {} cidrs per deny_ports entry ({} given)",
            burrow_net::policy::MAX_PORT_DENIAL_CIDRS,
            rule.cidrs.len()
        ));
    }
    for cidr in &rule.cidrs {
        if !is_ip_cidr(cidr) {
            return Err(format!(
                "deny_ports cidr {cidr:?} is not an IPv4 or IPv6 CIDR"
            ));
        }
    }
    Ok(())
}

/// Checks one ingress rule, for the same reason as [`validate_port_rule`].
fn validate_ingress_rule(rule: &common::IngressRule) -> Result<(), String> {
    let protocol = common::IngressProtocol::try_from(rule.protocol).map_err(|_| {
        format!(
            "ingress protocol {} is not tcp, udp, icmp or unspecified",
            rule.protocol
        )
    })?;
    let limit = burrow_net::policy::MAX_INGRESS_ENTRIES;
    if rule.ports.len() > limit || rule.sources.len() > limit {
        return Err(format!(
            "at most {limit} ports and {limit} sources per ingress rule"
        ));
    }
    if protocol == common::IngressProtocol::Icmp && !rule.ports.is_empty() {
        return Err("an icmp ingress rule takes no ports".into());
    }
    for range in &rule.ports {
        if !(1..=65535).contains(&range.port) {
            return Err(format!(
                "ingress port {} out of range (1..=65535)",
                range.port
            ));
        }
        if range.port_end != 0 && !(range.port..=65535).contains(&range.port_end) {
            return Err(format!(
                "ingress port_end {} must be 0 or between port {} and 65535",
                range.port_end, range.port
            ));
        }
    }
    for source in &rule.sources {
        if !is_ip_cidr(source) {
            return Err(format!(
                "ingress source {source:?} is not an IPv4 or IPv6 CIDR"
            ));
        }
    }
    Ok(())
}

/// HTTP rules one policy may carry. Every request to an inspected host walks
/// the list, so its length is part of the per-request cost.
const MAX_HTTP_RULES: usize = 64;

fn validate_http_rule(rule: &common::HttpRule) -> Result<(), String> {
    if rule.hosts.is_empty() {
        return Err("an http rule names no hosts".into());
    }
    for host in &rule.hosts {
        if !is_host_glob(host) {
            return Err(format!("http rule host {host:?} is not a domain glob"));
        }
    }
    for method in &rule.methods {
        if method.is_empty()
            || !method
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'-' || b == b'_')
        {
            return Err(format!(
                "http rule method {method:?} is not an uppercase token or ANY"
            ));
        }
    }
    for path in &rule.paths {
        if !path.starts_with('/') {
            return Err(format!("http rule path {path:?} must start with '/'"));
        }
        if path.len() > proxypolicy::MAX_PATTERN {
            return Err(format!(
                "an http rule path is at most {} bytes",
                proxypolicy::MAX_PATTERN
            ));
        }
    }
    Ok(())
}

/// A domain glob, or the `*` / `**` that names every host.
fn is_host_glob(value: &str) -> bool {
    value == "*" || value == "**" || is_domain_glob(value)
}

/// A host name with no wildcard: what an open-mode rule may name.
fn is_exact_host(value: &str) -> bool {
    !value.contains('*') && is_domain_glob(value)
}

/// The rule the proxy holds for `rule` in the sandbox `sandbox_id`.
///
/// A rule bound to another sandbox, which is what a policy copied by a fork
/// or a snapshot carries when its credential came from a scoped secret,
/// refuses the requests it would have claimed rather than set a credential
/// the secret was never scoped to, or let those requests go without it. So
/// does a rule that will not compile: validated at the API door, one arriving
/// here means the policy in force is not the one that was written.
pub(crate) fn load_rule(rule: &common::RequestRule, sandbox_id: &str) -> proxypolicy::Rule {
    let refusal = |reason: String| proxypolicy::Rule {
        domain: rule.domain.clone(),
        matcher: None,
        action: proxypolicy::Action::Refuse(reason),
        expires_at_unix_ms: rule.expires_at_unix_ms,
    };
    match compile_rule(rule) {
        Ok(compiled)
            if !rule.bound_sandbox_id.is_empty() && rule.bound_sandbox_id != sandbox_id =>
        {
            proxypolicy::Rule {
                action: proxypolicy::Action::Refuse(format!(
                    "the rule for {} is bound to another sandbox",
                    rule.domain
                )),
                ..compiled
            }
        }
        Ok(compiled) => compiled,
        Err(err) => refusal(format!("unusable policy rule: {err}")),
    }
}

/// Turns one wire rule into the compiled rule the proxy evaluates.
///
/// The same function validates and loads, so a rule the API door accepted is a
/// rule the proxy can certainly run, and one it could not compile is refused
/// where the operator can still read the error rather than at the request that
/// would have used it.
pub(crate) fn compile_rule(rule: &common::RequestRule) -> Result<proxypolicy::Rule, String> {
    if !is_domain_glob(&rule.domain) {
        return Err(format!(
            "rule domain {:?} is not a domain glob",
            rule.domain
        ));
    }
    let matcher = rule.r#match.as_ref().map(compile_match).transpose()?;
    let action = match rule.action.as_ref() {
        None => return Err(format!("the rule for {:?} names no action", rule.domain)),
        Some(common::request_rule::Action::SetHeaders(set)) => {
            if set.headers.len() > proxypolicy::MAX_MATCH_ENTRIES {
                return Err(format!(
                    "a rule sets at most {} headers",
                    proxypolicy::MAX_MATCH_ENTRIES
                ));
            }
            let mut headers = Vec::with_capacity(set.headers.len());
            for header in &set.headers {
                if header.name.is_empty() || !header.name.bytes().all(is_tchar) {
                    return Err(format!("{:?} is not a header token", header.name));
                }
                // A name or value carrying CRLF would forge header lines in
                // every request the proxy rewrites: a request smuggled by the
                // policy rather than by the guest.
                if header
                    .value
                    .bytes()
                    .any(|b| b == b'\r' || b == b'\n' || b == 0)
                {
                    return Err(format!(
                        "the value for {:?} contains a line break",
                        header.name
                    ));
                }
                headers.push((header.name.clone(), header.value.clone()));
            }
            proxypolicy::Action::SetHeaders(headers)
        }
        Some(common::request_rule::Action::Forward(forward)) => {
            let target = proxypolicy::ForwardTarget::parse(&forward.url)?;
            if forward
                .secret
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                return Err("a forward secret contains a line break".into());
            }
            proxypolicy::Action::Forward(proxypolicy::Forward {
                target,
                url: forward.url.clone(),
                secret: forward.secret.clone(),
            })
        }
    };
    Ok(proxypolicy::Rule {
        domain: rule.domain.clone(),
        matcher,
        action,
        expires_at_unix_ms: rule.expires_at_unix_ms,
    })
}

fn compile_match(matcher: &common::RequestMatch) -> Result<proxypolicy::RequestMatch, String> {
    let entries = |what: &str, len: usize| {
        if len > proxypolicy::MAX_MATCH_ENTRIES {
            Err(format!(
                "a matcher names at most {} {what} entries ({len} given)",
                proxypolicy::MAX_MATCH_ENTRIES
            ))
        } else {
            Ok(())
        }
    };
    entries("method", matcher.methods.len())?;
    entries("query", matcher.query.len())?;
    entries("header", matcher.headers.len())?;

    for method in &matcher.methods {
        if method.is_empty() || !method.bytes().all(is_tchar) {
            return Err(format!("{method:?} is not a method token"));
        }
    }
    Ok(proxypolicy::RequestMatch {
        path: matcher
            .path
            .as_ref()
            .map(compile_string_match)
            .transpose()?,
        methods: matcher.methods.clone(),
        query: compile_fields(&matcher.query)?,
        headers: compile_fields(&matcher.headers)?,
    })
}

fn compile_fields(
    fields: &[common::FieldMatch],
) -> Result<Vec<(String, proxypolicy::Match)>, String> {
    fields
        .iter()
        .map(|field| {
            if field.key.is_empty() {
                return Err("a matcher entry names no key".to_string());
            }
            let value = field
                .value
                .as_ref()
                .ok_or_else(|| format!("the matcher entry for {:?} names no value", field.key))?;
            Ok((field.key.clone(), compile_string_match(value)?))
        })
        .collect()
}

fn compile_string_match(value: &common::StringMatch) -> Result<proxypolicy::Match, String> {
    let op = match common::StringMatchOp::try_from(value.op) {
        Ok(common::StringMatchOp::Exact) => proxypolicy::MatchOp::Exact,
        Ok(common::StringMatchOp::StartsWith) => proxypolicy::MatchOp::StartsWith,
        Ok(common::StringMatchOp::Regex) => proxypolicy::MatchOp::Regex,
        _ => return Err("a match names no comparison".into()),
    };
    proxypolicy::Match::compile(op, &value.value)
}

/// Strictly `a.b.c.d/prefix`, IPv4 only, nothing else in the string.
fn is_ipv4_cidr(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    if address.parse::<std::net::Ipv4Addr>().is_err() {
        return false;
    }
    // Digits only, checked before parsing: `u8::from_str` accepts a leading
    // `+`, and nothing but digits may reach the nft script.
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(prefix.parse::<u8>(), Ok(bits) if bits <= 32)
}

/// Strictly `address/prefix` in either family, nothing else in the string.
fn is_ip_cidr(value: &str) -> bool {
    if is_ipv4_cidr(value) {
        return true;
    }
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    // `Ipv6Addr::from_str` refuses whitespace and zone ids, so nothing but
    // the address itself survives this.
    if address.parse::<std::net::Ipv6Addr>().is_err() {
        return false;
    }
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(prefix.parse::<u8>(), Ok(bits) if bits <= 128)
}

/// A hostname or a `*.`-prefixed glob, and nothing else.
///
/// The same shape `allow_domains` entries have, because the two are matched by
/// the same code: a pattern that cannot match anything is a rule the caller
/// believes is in force and is not.
fn is_domain_glob(value: &str) -> bool {
    let labels = value.strip_prefix("*.").unwrap_or(value);
    if labels.is_empty() || labels.len() > 253 {
        return false;
    }
    labels.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// RFC 9110 `tchar`: what a header name may contain.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Replaces every brokered credential in a record with a placeholder.
///
/// The value is held on the node so the proxy can set it, and nothing outside
/// needs to read it back: echoing it would hand the credential to exactly the
/// callers brokering exists to keep it from. Applied to every response that
/// carries a policy outward.
fn redact_secrets(mut sandbox: common::Sandbox) -> common::Sandbox {
    if let Some(network) = sandbox
        .policy
        .as_mut()
        .and_then(|policy| policy.network.as_mut())
    {
        for rule in &mut network.rules {
            match rule.action.as_mut() {
                Some(common::request_rule::Action::SetHeaders(set)) => {
                    for header in &mut set.headers {
                        header.value = REDACTED.to_string();
                    }
                }
                // The secret authenticates the node to the endpoint, so it is
                // exactly as much a secret as an injected value is. A rule
                // without one stays visibly without one.
                Some(common::request_rule::Action::Forward(forward))
                    if !forward.secret.is_empty() =>
                {
                    forward.secret = REDACTED.to_string();
                }
                _ => {}
            }
        }
    }
    for value in sandbox.kit_credentials.values_mut() {
        *value = REDACTED.to_string();
    }
    sandbox
}

const REDACTED: &str = "<redacted>";

/// Puts back the values a caller sent as `<redacted>`, from the policy they
/// replace.
///
/// Every policy a node returns has its brokered values redacted, so a caller
/// adding or removing one rule by reading the policy, changing it and sending
/// it back sends the placeholder for every other value. Kept literally, that
/// would set `<redacted>` as the credential. Instead each placeholder takes the
/// value of the rule in `previous` with the same domain and the same header
/// name, or the same forward URL; a placeholder with no such rule to take a
/// value from is refused, since there is no value it could stand for.
///
/// Output-only fields are cleared on the way in, so a policy read back and
/// sent again does not carry them as though they were requests.
pub(crate) fn restore_redacted(
    network: &mut common::NetworkPolicy,
    previous: Option<&common::NetworkPolicy>,
) -> Result<(), Status> {
    let previous_rules = previous.map(|p| p.rules.as_slice()).unwrap_or_default();
    for rule in &mut network.rules {
        let domain = rule.domain.clone();
        match rule.action.as_mut() {
            Some(common::request_rule::Action::SetHeaders(set)) => {
                for header in &mut set.headers {
                    if header.value != REDACTED {
                        continue;
                    }
                    header.value = previous_rules
                        .iter()
                        .filter(|old| old.domain == domain)
                        .find_map(|old| match old.action.as_ref() {
                            Some(common::request_rule::Action::SetHeaders(old)) => old
                                .headers
                                .iter()
                                .find(|h| h.name.eq_ignore_ascii_case(&header.name))
                                .map(|h| h.value.clone()),
                            _ => None,
                        })
                        .ok_or_else(|| {
                            Status::invalid_argument(format!(
                                "the {} header for {domain} is {REDACTED}, and the policy it \
                                 replaces has no value for it to keep",
                                header.name
                            ))
                        })?;
                }
            }
            Some(common::request_rule::Action::Forward(forward)) if forward.secret == REDACTED => {
                forward.secret = previous_rules
                    .iter()
                    .filter(|old| old.domain == domain)
                    .find_map(|old| match old.action.as_ref() {
                        Some(common::request_rule::Action::Forward(old))
                            if old.url == forward.url =>
                        {
                            Some(old.secret.clone())
                        }
                        _ => None,
                    })
                    .ok_or_else(|| {
                        Status::invalid_argument(format!(
                            "the forward secret for {domain} is {REDACTED}, and the policy it \
                             replaces has no value for it to keep"
                        ))
                    })?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Maps a public Exec message onto the agent protocol. A second `Start` is
/// dropped: the stream already has one, and the agent rejects duplicates.
fn translate_exec_input(msg: api::ExecInput) -> Option<guestpb::ExecInput> {
    use api::exec_input::Input as ApiInput;
    use guestpb::exec_input::Input as AgentInput;

    let input = match msg.input? {
        ApiInput::Stdin(bytes) => AgentInput::Stdin(bytes),
        ApiInput::Signal(sig) => AgentInput::Signal(sig),
        ApiInput::Resize(size) => AgentInput::Resize(guestpb::ExecResize {
            rows: size.rows,
            cols: size.cols,
        }),
        ApiInput::IsStdinEof(eof) => AgentInput::IsStdinEof(eof),
        ApiInput::Start(_) => return None,
    };
    Some(guestpb::ExecInput { input: Some(input) })
}

/// Replays command `id`'s log from `from` and follows it to the command's
/// exit. `input`, the guest attach carrying the caller's input, is held open
/// for as long as the caller follows; its output is the log's, read here, but
/// the exit it reports is noted. `exit`, for a command the guest says has
/// exited, ends the follow once nothing more has arrived for a moment, so a
/// follow ends even when the exit never reaches the log.
fn follow_log(
    sandbox: &std::sync::Arc<RunningSandbox>,
    id: String,
    from: u64,
    input: Option<BoxStream<guestpb::ExecOutput>>,
    exit: Option<burrow_common::cmdlog::Frame>,
) -> BoxStream<api::ExecOutput> {
    follow(
        std::sync::Arc::downgrade(sandbox),
        std::sync::Arc::clone(&sandbox.logs),
        id,
        from,
        input,
        exit,
    )
}

/// [`follow_log`], with the feed restarted through `sandbox` whenever the
/// log goes quiet, in case the one running has stalled.
fn follow(
    sandbox: std::sync::Weak<RunningSandbox>,
    logs: std::sync::Arc<crate::cmdlogs::CommandLogs>,
    id: String,
    from: u64,
    mut input: Option<BoxStream<guestpb::ExecOutput>>,
    mut exit: Option<burrow_common::cmdlog::Frame>,
) -> BoxStream<api::ExecOutput> {
    use burrow_common::cmdlog::{Frame, Replayed};
    use tokio::sync::broadcast::error::RecvError;

    const REPLAY_BUDGET: usize = 256 << 10;
    const EXIT_SETTLE: std::time::Duration = std::time::Duration::from_secs(2);
    const REFEED: std::time::Duration = std::time::Duration::from_secs(5);
    let wrap = |output| api::ExecOutput {
        output: Some(output),
    };
    Box::pin(async_stream::try_stream! {
        let mut offset = from;
        let mut follow = logs.follow(&id, offset);
        loop {
            if let Some(plan) = follow.plan.take() {
                let (tx, mut rx) = tokio::sync::mpsc::channel(4);
                let end = plan.end();
                let reading = tokio::task::spawn_blocking(move || {
                    plan.read(REPLAY_BUDGET, |batch| tx.blocking_send(batch).is_ok())
                });
                while let Some(batch) = rx.recv().await {
                    for step in batch {
                        match step {
                            Replayed::Lost(lost) => {
                                yield wrap(api::exec_output::Output::LostBytes(lost));
                            }
                            Replayed::Frame(frame) => {
                                for output in crate::cmdlogs::outputs(frame) {
                                    yield wrap(output);
                                }
                            }
                        }
                    }
                }
                reading
                    .await
                    .map_err(|err| Status::internal(format!("reading a command log: {err}")))?
                    .map_err(|err| Status::internal(format!("reading a command log: {err}")))?;
                if follow.has_exit {
                    return;
                }
                offset = offset.max(end);
            }
            let next = tokio::select! {
                next = follow.live.recv() => Some(next),
                () = tokio::time::sleep(EXIT_SETTLE), if exit.is_some() => None,
                said = guest_exit(input.as_mut()), if exit.is_none() && input.is_some() => {
                    match said {
                        Some(said) => exit = Some(said),
                        None => input = None,
                    }
                    continue;
                }
                () = tokio::time::sleep(REFEED), if exit.is_none() => {
                    if let Some(sandbox) = sandbox.upgrade() {
                        sandbox.ensure_feed();
                    }
                    continue;
                }
            };
            let Some(next) = next else {
                for output in crate::cmdlogs::outputs(exit.clone().expect("timed out on one")) {
                    yield wrap(output);
                }
                return;
            };
            match next {
                Ok(live) if live.id == id => {
                    if let Frame::Exit { .. } = live.frame {
                        for output in crate::cmdlogs::outputs(live.frame) {
                            yield wrap(output);
                        }
                        return;
                    }
                    let end = live.at + live.frame.len() as u64;
                    if end <= offset {
                        continue;
                    }
                    if live.at > offset {
                        yield wrap(api::exec_output::Output::LostBytes(live.at - offset));
                    }
                    let frame = live.frame.tail(offset.saturating_sub(live.at) as usize);
                    offset = end;
                    for output in crate::cmdlogs::outputs(frame) {
                        yield wrap(output);
                    }
                }
                Ok(_) => {}
                // Fell behind: what was skipped is in the log.
                Err(RecvError::Lagged(_)) => follow = logs.follow(&id, offset),
                Err(RecvError::Closed) => return,
            }
        }
    })
}

/// The exit the guest's attach reports, skipping the output before it.
/// `None` once the stream ends without one.
async fn guest_exit(
    input: Option<&mut BoxStream<guestpb::ExecOutput>>,
) -> Option<burrow_common::cmdlog::Frame> {
    use guestpb::exec_output::Output;
    let input = input?;
    let mut signal = 0;
    while let Some(Ok(msg)) = input.next().await {
        match msg.output {
            Some(Output::ExitSignal(said)) => signal = said,
            Some(Output::ExitCode(code)) => {
                return Some(burrow_common::cmdlog::Frame::Exit { code, signal });
            }
            _ => {}
        }
    }
    None
}

fn translate_exec_output(msg: guestpb::ExecOutput) -> api::ExecOutput {
    use api::exec_output::Output as ApiOutput;
    use guestpb::exec_output::Output as AgentOutput;

    api::ExecOutput {
        output: msg.output.map(|out| match out {
            AgentOutput::Stdout(b) => ApiOutput::Stdout(b),
            AgentOutput::Stderr(b) => ApiOutput::Stderr(b),
            AgentOutput::ExitCode(c) => ApiOutput::ExitCode(c),
            AgentOutput::CommandId(id) => ApiOutput::CommandId(bounded(id, MAX_COMMAND_ID)),
            AgentOutput::ExitSignal(signal) => ApiOutput::ExitSignal(signal),
            AgentOutput::LostBytes(lost) => ApiOutput::LostBytes(lost),
        }),
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn an_activation_names_a_well_formed_key_or_kms_host() {
        let activation = |product_key: &str, kms_host: &str| nodepb::NodeActivation {
            product_key: product_key.into(),
            kms_host: kms_host.into(),
        };
        assert!(validate_activation(&activation("VDYBN-27WPP-V4HQT-9VMD4-VMK7H", "")).is_ok());
        assert!(validate_activation(&activation("", "kms.example.com:1688")).is_ok());
        assert!(validate_activation(&activation("", "[2001:db8::1]:1688")).is_ok());
        for (key, host) in [
            ("", ""),
            ("VDYBN-27WPP-V4HQT-9VMD4", ""),
            ("VDYBN-27WPP-V4HQT-9VMD4-VMK7H /ato", ""),
            ("", "kms.example.com /skms"),
            ("", "a,b"),
        ] {
            assert!(
                validate_activation(&activation(key, host)).is_err(),
                "{key:?} {host:?}"
            );
        }
    }

    /// A traversal-shaped id becomes a path this sandbox's own setup will
    /// `remove_dir_all` and recreate, so it must be refused before it gets
    /// that far, exactly like the orchestrator already refuses one of its
    /// own callers.
    #[test]
    fn a_path_traversal_shaped_id_is_refused() {
        for id in ["../../etc", "..", ".", "a/b", ".hidden", ""] {
            assert!(
                validate_sandbox_id("sandbox_id", id).is_err(),
                "{id:?} should be refused"
            );
        }
    }

    #[test]
    fn an_ordinary_generated_or_chosen_id_is_accepted() {
        for id in ["sbx_4f9a1c2e", "my-sandbox", "a.b-c_9"] {
            assert!(
                validate_sandbox_id("sandbox_id", id).is_ok(),
                "{id:?} should be accepted"
            );
        }
    }

    #[test]
    fn an_id_longer_than_a_dns_label_is_refused() {
        assert!(validate_sandbox_id("sandbox_id", &"a".repeat(64)).is_err());
        assert!(validate_sandbox_id("sandbox_id", &"a".repeat(63)).is_ok());
    }

    fn policy(cidrs: &[&str], ports: &[u32]) -> common::NetworkPolicy {
        common::NetworkPolicy {
            allow_cidrs: cidrs.iter().map(|c| (*c).to_string()).collect(),
            allow_ports: ports.to_vec(),
            ..Default::default()
        }
    }

    /// Keeping evicted snapshots only bounds the disk if they expire, so the
    /// combinations that would keep them forever are refused at the edge rather
    /// than found when a node fills up.
    #[test]
    fn keeping_evicted_snapshots_needs_a_cap_and_an_expiry() {
        let resources = |keep_last, expiry| common::Policy {
            snapshots: Some(common::SnapshotPolicy {
                is_evicted_kept: true,
                keep_last,
                expiration_secs: expiry,
            }),
            ..Default::default()
        };
        // Nothing is ever evicted, so the flag cannot mean anything.
        assert!(validate_policy(&resources(0, 3_600)).is_err());
        // Evicted, kept, and never reclaimed.
        assert!(validate_policy(&resources(3, 0)).is_err());
        assert!(validate_policy(&resources(3, 3_600)).is_ok());

        // And the flag is not required: the default deletes, as it always did.
        assert!(
            validate_policy(&common::Policy {
                snapshots: Some(common::SnapshotPolicy {
                    keep_last: 3,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .is_ok()
        );
    }

    #[test]
    fn a_plain_policy_is_accepted() {
        let ok = policy(&["10.0.0.0/8", "192.168.1.4/32"], &[1, 443, 65535]);
        assert!(validate_network_policy(&ok).is_ok());
    }

    #[test]
    fn a_port_outside_u16_is_refused() {
        // The bug: this reached nftables rendering, where it broke the whole
        // node's ruleset rather than just this sandbox.
        for bad in [0, 65536, 70000, u32::MAX] {
            assert!(
                validate_network_policy(&policy(&[], &[bad])).is_err(),
                "port {bad} should be refused"
            );
        }
    }

    #[test]
    fn a_membership_port_outside_u16_is_refused() {
        let membership = |ports: Vec<u32>| common::NetworkMembership {
            network: "team".into(),
            ingress_ports: ports,
            ..Default::default()
        };
        assert!(validate_membership(&membership(vec![1, 8080, 65535])).is_ok());
        for bad in [vec![0], vec![8080, 65536], vec![80; 65]] {
            assert!(validate_membership(&membership(bad)).is_err());
        }
    }

    #[test]
    fn only_a_strict_ipv4_cidr_is_accepted() {
        for bad in [
            "10.0.0.0",
            "10.0.0.0/33",
            "10.0.0.0/8 ",
            " 10.0.0.0/8",
            "10.0.0.0/8\nadd rule inet burrow forward accept",
            "10.0.0.0/+8",
            "::/0",
            "2001:db8::/32",
            "example.com/8",
            "",
        ] {
            assert!(!is_ipv4_cidr(bad), "{bad:?} should not be a usable cidr");
            assert!(validate_network_policy(&policy(&[bad], &[])).is_err());
        }
    }

    fn inspected(rules: Vec<common::RequestRule>) -> common::NetworkPolicy {
        common::NetworkPolicy {
            mode: common::NetworkMode::Allowlist as i32,
            is_tls_inspected: true,
            rules,
            ..Default::default()
        }
    }

    /// The rule an `--inject-header` becomes: one domain, no matcher, one
    /// header set.
    fn header(domain: &str, name: &str, value: &str) -> common::RequestRule {
        common::RequestRule {
            domain: domain.into(),
            r#match: None,
            action: Some(common::request_rule::Action::SetHeaders(
                common::SetHeaders {
                    headers: vec![common::HeaderValue {
                        name: name.into(),
                        value: value.into(),
                    }],
                },
            )),
            ..Default::default()
        }
    }

    fn pattern(op: common::StringMatchOp, value: &str) -> common::StringMatch {
        common::StringMatch {
            op: op as i32,
            value: value.into(),
        }
    }

    fn forwarding(domain: &str, url: &str) -> common::RequestRule {
        common::RequestRule {
            domain: domain.into(),
            r#match: None,
            action: Some(common::request_rule::Action::Forward(
                common::ForwardRequest {
                    url: url.into(),
                    secret: "shared".into(),
                },
            )),
            ..Default::default()
        }
    }

    fn port_rule(
        protocol: common::PortProtocol,
        port: u32,
        end: u32,
        cidrs: &[&str],
    ) -> common::PortRule {
        common::PortRule {
            protocol: protocol as i32,
            port,
            port_end: end,
            cidrs: cidrs.iter().map(|c| (*c).to_string()).collect(),
        }
    }

    #[test]
    fn port_denials_are_accepted_in_every_mode() {
        for mode in [
            common::NetworkMode::Open,
            common::NetworkMode::Allowlist,
            common::NetworkMode::None,
        ] {
            let mut ok = policy(&[], &[]);
            ok.mode = mode as i32;
            ok.is_ipv6_denied = true;
            ok.deny_ports = vec![
                port_rule(common::PortProtocol::Tcp, 25, 0, &[]),
                port_rule(common::PortProtocol::Tcp, 465, 587, &[]),
                port_rule(common::PortProtocol::Unspecified, 1, 65535, &["10.0.0.0/8"]),
                port_rule(common::PortProtocol::Udp, 53, 53, &["2001:db8::/32"]),
            ];
            assert!(validate_network_policy(&ok).is_ok(), "{mode:?}");
        }
    }

    #[test]
    fn a_malformed_port_denial_is_refused() {
        use common::PortProtocol::{Tcp, Udp};
        let too_many_cidrs: Vec<String> = (0..=burrow_net::policy::MAX_PORT_DENIAL_CIDRS)
            .map(|i| format!("10.0.{i}.0/24"))
            .collect();
        let too_many_cidrs: Vec<&str> = too_many_cidrs.iter().map(String::as_str).collect();
        let mut unknown_protocol = port_rule(Tcp, 25, 0, &[]);
        unknown_protocol.protocol = 9;
        for bad in [
            port_rule(Tcp, 0, 0, &[]),
            port_rule(Tcp, 65536, 0, &[]),
            port_rule(Udp, 600, 599, &[]),
            port_rule(Tcp, 1, 65536, &[]),
            port_rule(
                Tcp,
                25,
                0,
                &["10.0.0.0/8\nadd rule inet burrow sandbox accept"],
            ),
            port_rule(Tcp, 25, 0, &["10.0.0.0"]),
            port_rule(Tcp, 25, 0, &too_many_cidrs),
            unknown_protocol,
        ] {
            let mut policy = policy(&[], &[]);
            policy.mode = common::NetworkMode::Open as i32;
            policy.deny_ports = vec![bad.clone()];
            assert!(
                validate_network_policy(&policy).is_err(),
                "{bad:?} should be refused"
            );
        }

        let mut policy = policy(&[], &[]);
        policy.deny_ports =
            vec![port_rule(Tcp, 25, 0, &[]); burrow_net::policy::MAX_PORT_DENIALS + 1];
        assert!(validate_network_policy(&policy).is_err());
    }

    #[test]
    fn denied_ranges_are_held_to_the_same_strictness_as_allowed_ones() {
        let mut ok = policy(&[], &[]);
        ok.deny_cidrs = vec!["10.0.0.0/8".into(), "169.254.169.254/32".into()];
        assert!(validate_network_policy(&ok).is_ok());

        // IPv6 ranges are denials too.
        ok.deny_cidrs = vec!["2001:db8::/32".into(), "::/0".into()];
        assert!(validate_network_policy(&ok).is_ok());

        for bad in [
            "10.0.0.0",
            "10.0.0.0/33",
            "10.0.0.0/8\nadd rule inet burrow sandbox accept",
            "2001:db8::",
            "2001:db8::/129",
            "fe80::1%eth0/64",
            "2001:db8::/32\nadd rule inet burrow sandbox accept",
            "",
        ] {
            let mut policy = policy(&[], &[]);
            policy.deny_cidrs = vec![bad.to_string()];
            assert!(
                validate_network_policy(&policy).is_err(),
                "{bad:?} should be refused"
            );
        }
    }

    #[test]
    fn a_brokered_header_is_accepted_only_on_an_inspected_allowlist() {
        assert!(
            validate_network_policy(&inspected(vec![header(
                "api.example.com",
                "Authorization",
                "Bearer t"
            )]))
            .is_ok()
        );

        // Without inspection the proxy never sees a request to rewrite.
        let mut uninspected = inspected(vec![header("api.example.com", "X-Key", "k")]);
        uninspected.is_tls_inspected = false;
        assert!(validate_network_policy(&uninspected).is_err());

        // And inspection itself means nothing without egress.
        let mut none = inspected(vec![]);
        none.mode = common::NetworkMode::None as i32;
        assert!(validate_network_policy(&none).is_err());
    }

    /// A name or value carrying CRLF would forge header lines in every request
    /// the proxy rewrites: a request smuggled by the policy itself.
    #[test]
    fn a_header_that_could_forge_lines_is_refused() {
        for rule in [
            header("api.example.com", "X-Key", "v\r\nX-Evil: 1"),
            header("api.example.com", "X-Key", "v\nX-Evil: 1"),
            header("api.example.com", "X-Key", "v\0"),
            header("api.example.com", "X Key", "v"),
            header("api.example.com", "X:Key", "v"),
            header("api.example.com", "", "v"),
            header("", "X-Key", "v"),
            header("  ", "X-Key", "v"),
            header("api example.com", "X-Key", "v"),
            header("*.example.com\nadd rule", "X-Key", "v"),
        ] {
            assert!(
                validate_network_policy(&inspected(vec![rule.clone()])).is_err(),
                "{rule:?} should be refused"
            );
        }
        assert!(is_domain_glob("*.pythonhosted.org"));
        assert!(is_domain_glob("pypi.org"));
        assert!(!is_domain_glob("*"));
        assert!(!is_domain_glob("a..b"));
    }

    /// The value exists so the proxy can use it, not so callers can read it
    /// back: brokering that hands the secret to whoever asks brokers nothing.
    #[test]
    fn read_paths_never_carry_a_brokered_secret() {
        let sandbox = common::Sandbox {
            id: "sbx".into(),
            policy: Some(common::Policy {
                network: Some(inspected(vec![
                    header("api.example.com", "Authorization", "Bearer super-secret"),
                    forwarding("gate.example.com", "http://gate.internal/"),
                ])),
                ..Default::default()
            }),
            ..Default::default()
        };
        let redacted = redact_secrets(sandbox);
        let network = redacted.policy.unwrap().network.unwrap();
        let Some(common::request_rule::Action::SetHeaders(set)) = &network.rules[0].action else {
            panic!("expected a set-headers rule");
        };
        assert_eq!(set.headers[0].value, REDACTED);
        // Everything else about the rule stays visible, so an operator can
        // still see which header goes where.
        assert_eq!(set.headers[0].name, "Authorization");
        assert_eq!(network.rules[0].domain, "api.example.com");

        // The forward secret is exactly as much a secret as an injected value.
        let Some(common::request_rule::Action::Forward(forward)) = &network.rules[1].action else {
            panic!("expected a forward rule");
        };
        assert_eq!(forward.secret, REDACTED);
        assert_eq!(forward.url, "http://gate.internal/");
    }

    #[test]
    fn a_matcher_is_compiled_at_the_door_and_a_bad_pattern_is_refused() {
        let matched = |matcher: common::RequestMatch| {
            let mut rule = header("api.example.com", "X-Key", "k");
            rule.r#match = Some(matcher);
            validate_network_policy(&inspected(vec![rule]))
        };
        assert!(
            matched(common::RequestMatch {
                path: Some(pattern(common::StringMatchOp::Regex, r"^/v\d+/")),
                methods: vec!["GET".into(), "POST".into()],
                query: vec![common::FieldMatch {
                    key: "tenant".into(),
                    value: Some(pattern(common::StringMatchOp::Exact, "acme")),
                }],
                headers: vec![common::FieldMatch {
                    key: "X-Client".into(),
                    value: Some(pattern(common::StringMatchOp::StartsWith, "cli/")),
                }],
            })
            .is_ok()
        );

        // A pattern that cannot compile is refused where the operator can read
        // the error, not at the request that would have used it.
        assert!(
            matched(common::RequestMatch {
                path: Some(pattern(common::StringMatchOp::Regex, "(unclosed")),
                ..Default::default()
            })
            .is_err()
        );
        // A comparison nobody named is not a comparison.
        assert!(
            matched(common::RequestMatch {
                path: Some(pattern(common::StringMatchOp::Unspecified, "/v1")),
                ..Default::default()
            })
            .is_err()
        );
        // Bounds: patterns, entry counts and methods.
        assert!(
            matched(common::RequestMatch {
                path: Some(pattern(
                    common::StringMatchOp::Exact,
                    &"x".repeat(proxypolicy::MAX_PATTERN + 1)
                )),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            matched(common::RequestMatch {
                methods: vec!["GET".into(); proxypolicy::MAX_MATCH_ENTRIES + 1],
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            matched(common::RequestMatch {
                methods: vec!["GET POST".into()],
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn a_forward_is_an_http_endpoint_and_needs_inspection_like_everything_else() {
        // Both schemes are endpoints burrow will dial. `https` is verified
        // against public roots, so the shared secret is protected in transit;
        // `http` protects it only by where the endpoint sits.
        for good in [
            "http://gate.internal:8080/inspect",
            "https://gate.example.com/inspect",
        ] {
            assert!(
                validate_network_policy(&inspected(vec![forwarding("api.example.com", good)]))
                    .is_ok(),
                "{good:?} should be accepted"
            );
        }

        for bad in [
            "https://gate.internal/?a=1",
            "http://gate.internal/?a=1",
            "ftp://gate.internal/",
            "gate.internal",
            "",
        ] {
            assert!(
                validate_network_policy(&inspected(vec![forwarding("api.example.com", bad)]))
                    .is_err(),
                "{bad:?} should be refused"
            );
        }

        let mut uninspected = inspected(vec![forwarding("api.example.com", "http://gate/")]);
        uninspected.is_tls_inspected = false;
        assert!(validate_network_policy(&uninspected).is_err());

        // A rule naming no action at all says nothing about what to do.
        let empty = common::RequestRule {
            domain: "api.example.com".into(),
            r#match: None,
            action: None,
            ..Default::default()
        };
        assert!(validate_network_policy(&inspected(vec![empty])).is_err());

        let too_many = vec![header("api.example.com", "X-K", "v"); proxypolicy::MAX_RULES + 1];
        assert!(validate_network_policy(&inspected(too_many)).is_err());
    }

    /// Create and fork reach the same allocation, the same nftables render and
    /// the same store, so a policy one refuses the other must refuse too.
    #[test]
    fn a_fork_override_is_held_to_the_create_checks() {
        let ok = common::Policy {
            network: Some(inspected(vec![header("api.example.com", "X-Key", "k")])),
            resources: Some(common::ResourcePolicy {
                vcpus: 2,
                mem_mib: 1024,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(validate_policy(&ok).is_ok());

        let mut forged = ok.clone();
        forged.network = Some(inspected(vec![header(
            "api.example.com",
            "X-Key",
            "v\r\nX-Evil: 1",
        )]));
        assert!(validate_policy(&forged).is_err());

        let mut oversized = ok.clone();
        oversized.resources = Some(common::ResourcePolicy {
            vcpus: MAX_VCPUS + 1,
            ..Default::default()
        });
        assert!(validate_policy(&oversized).is_err());

        // A cap above the vCPUs, or a pin to a CPU the node lacks, is refused.
        let mut capped = ok.clone();
        capped.resources = Some(common::ResourcePolicy {
            vcpus: 2,
            cpus: 0.5,
            ..Default::default()
        });
        assert!(validate_policy(&capped).is_ok());
        capped.resources.as_mut().unwrap().cpus = 2.5;
        assert!(validate_policy(&capped).is_err());
        capped.resources = Some(common::ResourcePolicy {
            cpuset_cpus: format!("0-{}", crate::sandbox::node_cpus()),
            ..Default::default()
        });
        assert!(validate_policy(&capped).is_err());

        // An unstated policy is the common case and must stay accepted.
        assert!(validate_policy(&common::Policy::default()).is_ok());
    }

    /// Tags are echoed to every caller and written to both tiers' stores, so
    /// the node checks them itself rather than trusting the orchestrator's
    /// identical check.
    #[test]
    fn tags_are_bounded_at_the_node_too() {
        use std::collections::HashMap;

        let ok: HashMap<String, String> = [("env".to_string(), "staging".to_string())]
            .into_iter()
            .collect();
        assert!(burrow_common::tags::validate(&ok).is_ok());

        let forged: HashMap<String, String> = [("env".to_string(), "a\nb".to_string())]
            .into_iter()
            .collect();
        assert!(burrow_common::tags::validate(&forged).is_err());

        let too_many: HashMap<String, String> = (0..=burrow_common::tags::MAX_TAGS)
            .map(|i| (format!("k{i}"), String::new()))
            .collect();
        assert!(burrow_common::tags::validate(&too_many).is_err());
    }

    fn scopes(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|p| (*p).to_string()).collect()
    }

    /// The bug a raw string prefix would have: `/data` is not a prefix of
    /// `/database` in any sense the caller meant.
    #[test]
    fn a_scope_matches_whole_components_only() {
        let only_data = scopes(&["/data"]);
        assert!(within_scopes(&only_data, "/data").is_ok());
        assert!(within_scopes(&only_data, "/data/in.csv").is_ok());
        assert!(within_scopes(&only_data, "/data/nested/deep/in.csv").is_ok());

        assert!(within_scopes(&only_data, "/database/dump.sql").is_err());
        assert!(within_scopes(&only_data, "/data-old/in.csv").is_err());
        assert!(within_scopes(&only_data, "/etc/shadow").is_err());
        assert!(within_scopes(&only_data, "/").is_err());

        // Trailing and doubled separators describe the same path.
        assert!(within_scopes(&scopes(&["/data/"]), "/data//in.csv").is_ok());

        // Several scopes, and a nested one inside another.
        let several = scopes(&["/work", "/data/public"]);
        assert!(within_scopes(&several, "/work/main.py").is_ok());
        assert!(within_scopes(&several, "/data/public/report.csv").is_ok());
        assert!(within_scopes(&several, "/data/private/report.csv").is_err());

        // A root scope is a scope over everything.
        assert!(within_scopes(&scopes(&["/"]), "/etc/shadow").is_ok());
    }

    /// Normalising after the prefix check would let `/work/../etc/shadow`
    /// through, so `..` never reaches the matcher at all.
    #[test]
    fn traversal_and_relative_paths_are_refused() {
        let work = scopes(&["/work"]);
        for bad in [
            "/work/../etc/shadow",
            "/work/sub/../../etc/shadow",
            "/..",
            "work/main.py",
            "../work/main.py",
            "",
        ] {
            assert!(
                within_scopes(&work, bad).is_err(),
                "{bad:?} should be refused"
            );
        }
        // A file merely named `..something` is not traversal.
        assert!(within_scopes(&work, "/work/..hidden").is_ok());
    }

    /// Absent means allowed: a sandbox created without an exec or fs policy
    /// has neither restricted.
    #[test]
    fn an_absent_section_allows_everything() {
        let open = common::Policy::default();
        assert!(check_exec(&open).is_ok());
        assert_eq!(check_upload(&open, "/etc/passwd").unwrap(), 0);
        assert!(check_download(&open, "/etc/shadow").is_ok());
        assert!(check_read_path(&open, "relative/path").is_ok());
    }

    /// A present section is enforced exactly as written.
    #[test]
    fn a_present_section_is_enforced() {
        let locked = common::Policy {
            exec: Some(common::ExecPolicy {
                is_exec_allowed: false,
            }),
            fs: Some(common::FsPolicy {
                is_upload_allowed: true,
                is_download_allowed: false,
                path_scopes: scopes(&["/work"]),
                max_upload_bytes: 1024,
            }),
            ..Default::default()
        };
        assert!(check_exec(&locked).is_err());
        assert_eq!(check_upload(&locked, "/work/in.csv").unwrap(), 1024);
        assert!(check_upload(&locked, "/etc/passwd").is_err());
        // Downloads are refused wherever they point, scope or not.
        assert!(check_download(&locked, "/work/in.csv").is_err());
        // A listing is not the file, so only the scopes apply to it.
        assert!(check_read_path(&locked, "/work").is_ok());
        assert!(check_read_path(&locked, "/etc").is_err());

        // A section that permits everything it names still reads as permission.
        let open = common::Policy {
            exec: Some(common::ExecPolicy {
                is_exec_allowed: true,
            }),
            fs: Some(common::FsPolicy {
                is_upload_allowed: true,
                is_download_allowed: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(check_exec(&open).is_ok());
        assert_eq!(check_upload(&open, "/anywhere").unwrap(), 0);
        assert!(check_download(&open, "/anywhere").is_ok());
    }

    /// A scope the matcher would refuse on sight is a confinement the caller
    /// believes is in force and is not, so it is refused at create instead.
    #[test]
    fn scopes_are_checked_when_the_policy_is_set() {
        let with = |paths: &[&str]| common::Policy {
            fs: Some(common::FsPolicy {
                path_scopes: scopes(paths),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(validate_policy(&with(&["/work", "/data/public"])).is_ok());

        for bad in ["work", "/work/../etc", "..", "/work\n/etc", "/work\0"] {
            assert!(validate_policy(&with(&[bad])).is_err(), "{bad:?}");
        }

        let too_many: Vec<&str> = std::iter::repeat_n("/work", MAX_PATH_SCOPES + 1).collect();
        assert!(validate_policy(&with(&too_many)).is_err());
    }

    /// The clocks a caller may move are exactly the ones a create sets and the
    /// reaper reads, and 0 keeps meaning "unlimited" rather than "unchanged":
    /// the request's optional fields carry that distinction instead.
    #[test]
    fn moved_clocks_leave_a_policy_a_create_would_accept() {
        let updated = common::Policy {
            resources: Some(common::ResourcePolicy {
                vcpus: 2,
                mem_mib: 1024,
                ..Default::default()
            }),
            lifetime: Some(common::LifetimePolicy {
                max_lifetime_secs: 0,
                idle_suspend_secs: 86_400,
                suspended_ttl_secs: u64::MAX,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(validate_policy(&updated).is_ok());
    }

    #[test]
    fn warm_shapes_are_bounded_at_both_ends() {
        assert_eq!(vcpus(0).unwrap(), 1);
        assert_eq!(vcpus(64).unwrap(), 64);
        assert!(vcpus(65).is_err());

        assert_eq!(mem_mib(0).unwrap(), 512);
        assert!(mem_mib(64).is_err());
        assert!(mem_mib(u32::MAX).is_err());
        assert_eq!(mem_mib(2048).unwrap(), 2048);

        assert_eq!(disk_mib(0).unwrap(), 0);
        assert!(disk_mib(u32::MAX).is_err());
    }

    /// A growth limit is at least the memory it grows from and at most the
    /// node's, 0 leaving it to the node.
    #[test]
    fn a_growth_limit_sits_between_the_memory_and_the_node_cap() {
        assert_eq!(max_mem_mib(1024, 0).unwrap(), 0);
        assert_eq!(max_mem_mib(1024, 1024).unwrap(), 1024);
        assert_eq!(max_mem_mib(1024, 16384).unwrap(), 16384);
        assert!(max_mem_mib(1024, 512).is_err());
        assert!(max_mem_mib(1024, 16385).is_err());
        assert_eq!(max_mem_mib(32768, 32768).unwrap(), 32768);
        assert_eq!(max_vcpus(2, 0).unwrap(), 0);
        assert_eq!(max_vcpus(2, 8).unwrap(), 8);
        assert!(max_vcpus(2, 1).is_err());
        assert!(max_vcpus(2, MAX_VCPUS + 1).is_err());
    }

    fn fs_req(op: api::fs_request::Op) -> api::FsRequest {
        api::FsRequest {
            sandbox_id: "sbx".into(),
            user: String::new(),
            op: Some(op),
        }
    }

    #[test]
    fn an_fs_read_or_write_carries_at_most_a_chunk() {
        use api::fs_request::Op;
        let chunk = burrow_proto::MAX_FILE_CHUNK;
        let read = |length| {
            check_fs_size(&Op::Read(api::FsRead {
                length,
                ..Default::default()
            }))
        };
        let write = |len| {
            check_fs_size(&Op::Write(api::FsWrite {
                data: vec![0; len],
                ..Default::default()
            }))
        };
        assert!(read(chunk as u32).is_ok());
        assert!(write(chunk).is_ok());
        let refused = write(chunk + 1).unwrap_err();
        assert_eq!(refused.code(), tonic::Code::InvalidArgument);
        assert!(
            refused.message().contains("at most 4194304 bytes"),
            "{refused}"
        );
        assert_eq!(
            read(chunk as u32 + 1).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }

    #[test]
    fn an_fs_call_is_a_write_when_it_can_change_anything() {
        use api::fs_request::Op;
        let open = |flags| {
            fs_req(Op::Open(api::FsOpen {
                path: "/work/f".into(),
                flags,
                mode: 0,
            }))
        };
        assert!(!fs_is_write(&open(0)));
        // O_RDWR, O_CREAT, O_TRUNC, O_APPEND.
        for flags in [0o2, 0o100, 0o1000, 0o2000] {
            assert!(fs_is_write(&open(flags)), "flags {flags:o}");
        }
        assert!(!fs_is_write(&fs_req(Op::Stat(api::FsStat::default()))));
        assert!(!fs_is_write(&fs_req(Op::Read(api::FsRead::default()))));
        assert!(fs_is_write(&fs_req(Op::Write(api::FsWrite::default()))));
        assert!(fs_is_write(&fs_req(Op::Fsync(api::FsFsync::default()))));
        assert!(fs_is_write(&fs_req(Op::Rename(api::FsRename::default()))));
        assert!(!fs_is_write(&api::FsRequest::default()));
    }

    #[test]
    fn every_path_an_fs_call_names_is_checked() {
        use api::fs_request::Op;
        let rename = Op::Rename(api::FsRename {
            src: "/work/a".into(),
            dst: "/etc/a".into(),
        });
        let named: Vec<&str> = fs_paths(&rename).iter().map(|(path, _)| *path).collect();
        assert_eq!(named, ["/work/a", "/etc/a"]);
        let copy = Op::Copy(api::FsCopy {
            src: "/work/a".into(),
            dst: "/work/b".into(),
            ..Default::default()
        });
        let needs: Vec<bool> = fs_paths(&copy)
            .iter()
            .map(|(_, need)| matches!(need, FsNeed::Write))
            .collect();
        assert_eq!(needs, [false, true]);
    }

    #[test]
    fn a_handle_call_is_held_to_the_coarse_permission() {
        use api::fs_request::Op;
        let policy = common::Policy {
            fs: Some(common::FsPolicy {
                is_upload_allowed: false,
                is_download_allowed: false,
                path_scopes: Vec::new(),
                max_upload_bytes: 0,
            }),
            ..Default::default()
        };
        assert!(check_fs_handle(&policy, &Op::Read(api::FsRead::default())).is_err());
        assert!(check_fs_handle(&policy, &Op::Write(api::FsWrite::default())).is_err());
        assert!(check_fs_handle(&policy, &Op::Close(api::FsHandle::default())).is_ok());
        assert!(check_fs_handle(&policy, &Op::Fstat(api::FsHandle::default())).is_ok());
        let open = common::Policy::default();
        assert!(check_fs_handle(&open, &Op::Read(api::FsRead::default())).is_ok());
    }

    /// A relayed call carries no token, and must act as the user it names:
    /// taking the relay's empty user ran every one of them as root.
    #[test]
    fn an_fs_call_acts_as_the_user_it_names_without_a_token() {
        assert_eq!(fs_caller(String::new(), "alice".into()).unwrap(), "alice");
        assert_eq!(fs_caller(String::new(), String::new()).unwrap(), "");
    }

    #[test]
    fn a_token_s_user_binds_the_call() {
        assert_eq!(fs_caller("alice".into(), String::new()).unwrap(), "alice");
        assert_eq!(fs_caller("alice".into(), "alice".into()).unwrap(), "alice");
        let refused = fs_caller("alice".into(), "root".into()).unwrap_err();
        assert_eq!(refused.code(), tonic::Code::PermissionDenied);
        // Empty is root, so a token for alice cannot ask for it either way.
        assert_eq!(
            fs_caller("alice".into(), "bob".into()).unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
    }

    #[test]
    fn a_policy_refusal_reads_as_the_kernel_s() {
        use api::fs_request::Op;
        let req = fs_req(Op::Rename(api::FsRename {
            src: "/work/a".into(),
            dst: "/etc/a".into(),
        }));
        let resp = fs_refused(&req, Status::permission_denied("outside the scopes")).unwrap();
        let Some(api::fs_response::Result::Error(err)) = resp.result else {
            panic!("a refusal is an FsError");
        };
        assert_eq!(
            (err.code.as_str(), err.errno, err.syscall.as_str()),
            ("EACCES", 13, "rename")
        );
        assert_eq!(
            (err.path.as_str(), err.dest.as_str()),
            ("/work/a", "/etc/a")
        );
        // Anything but a refusal stays the call's own error.
        let failed = fs_refused(&req, Status::unavailable("node down")).unwrap_err();
        assert_eq!(failed.code(), tonic::Code::Unavailable);
    }

    /// The guest's messages are the API's less sandbox_id, so a request
    /// survives the trip intact.
    #[test]
    fn an_fs_request_transcodes_to_the_guest_s() {
        let mut req = fs_req(api::fs_request::Op::Write(api::FsWrite {
            handle: 9,
            position: -1,
            data: b"x".to_vec(),
        }));
        req.user = "alice".into();
        let guest: guestpb::FsRequest = transcode(&req).unwrap();
        assert_eq!(guest.user, "alice");
        assert_eq!(
            guest.op,
            Some(guestpb::fs_request::Op::Write(guestpb::FsWrite {
                handle: 9,
                position: -1,
                data: b"x".to_vec(),
            }))
        );
    }

    fn open_inspected(rules: Vec<common::RequestRule>) -> common::NetworkPolicy {
        common::NetworkPolicy {
            mode: common::NetworkMode::Open as i32,
            is_tls_inspected: true,
            rules,
            ..Default::default()
        }
    }

    /// Open mode may inspect, but only hosts it names exactly, and none mode
    /// has nothing to inspect.
    #[test]
    fn open_mode_inspection_names_exact_hosts() {
        assert!(validate_network_policy(&open_inspected(Vec::new())).is_ok());
        assert!(
            validate_network_policy(&open_inspected(vec![header(
                "api.example.com",
                "Authorization",
                "Bearer t"
            )]))
            .is_ok()
        );
        for glob in ["*.example.com", "*"] {
            assert!(
                validate_network_policy(&open_inspected(vec![header(
                    glob,
                    "Authorization",
                    "Bearer t"
                )]))
                .is_err(),
                "{glob} names hosts nobody wrote down"
            );
        }
        // The same glob is still a rule domain in allowlist mode.
        assert!(
            validate_network_policy(&inspected(vec![header(
                "*.example.com",
                "Authorization",
                "Bearer t"
            )]))
            .is_ok()
        );

        let mut bounded = open_inspected(Vec::new());
        bounded.http_rules = vec![common::HttpRule {
            hosts: vec!["api.example.com".into()],
            ..Default::default()
        }];
        assert!(validate_network_policy(&bounded).is_err());

        let none = common::NetworkPolicy {
            mode: common::NetworkMode::None as i32,
            is_tls_inspected: true,
            ..Default::default()
        };
        assert!(validate_network_policy(&none).is_err());

        // Rules still need the opt-in in open mode, which is what gave the
        // guest the CA.
        let mut uninspected = open_inspected(vec![header("api.example.com", "X-K", "v")]);
        uninspected.is_tls_inspected = false;
        assert!(validate_network_policy(&uninspected).is_err());
    }

    /// An expired rule is reported as such on the way out, alongside its
    /// redacted value; one still live is not.
    #[test]
    fn a_returned_policy_reports_which_rules_have_expired() {
        let now = proxypolicy::now_unix_ms();
        let sandbox = common::Sandbox {
            policy: Some(common::Policy {
                network: Some(open_inspected(vec![
                    common::RequestRule {
                        expires_at_unix_ms: now - 1,
                        ..header("old.example.com", "Authorization", "Bearer old")
                    },
                    common::RequestRule {
                        expires_at_unix_ms: now + 60_000,
                        ..header("api.example.com", "Authorization", "Bearer new")
                    },
                    header("forever.example.com", "Authorization", "Bearer f"),
                ])),
                ..Default::default()
            }),
            ..Default::default()
        };
        let rules = redact_secrets(sandbox)
            .policy
            .unwrap()
            .network
            .unwrap()
            .rules;
        for rule in &rules {
            let Some(common::request_rule::Action::SetHeaders(set)) = &rule.action else {
                panic!("set_headers expected");
            };
            assert_eq!(set.headers[0].value, REDACTED);
        }
    }

    /// Reading a policy, adding a rule and sending it back keeps the values
    /// the read redacted, instead of setting `<redacted>` as a credential.
    #[test]
    fn a_redacted_value_sent_back_keeps_the_value_it_stands_for() {
        let previous = open_inspected(vec![
            header("api.example.com", "Authorization", "Bearer real"),
            forwarding("gate.example.com", "https://gate.example.com/x"),
        ]);
        let mut sent = open_inspected(vec![
            header("api.example.com", "authorization", REDACTED),
            common::RequestRule {
                r#match: None,
                action: Some(common::request_rule::Action::Forward(
                    common::ForwardRequest {
                        url: "https://gate.example.com/x".into(),
                        secret: REDACTED.into(),
                    },
                )),
                ..header("gate.example.com", "-", "-")
            },
            header("new.example.com", "Authorization", "Bearer added"),
        ]);
        restore_redacted(&mut sent, Some(&previous)).unwrap();
        let values: Vec<String> = sent
            .rules
            .iter()
            .map(|rule| match rule.action.as_ref().unwrap() {
                common::request_rule::Action::SetHeaders(set) => set.headers[0].value.clone(),
                common::request_rule::Action::Forward(forward) => forward.secret.clone(),
            })
            .collect();
        assert_eq!(values, vec!["Bearer real", "shared", "Bearer added"]);

        // A placeholder with nothing behind it is not a value.
        let mut orphan =
            open_inspected(vec![header("other.example.com", "Authorization", REDACTED)]);
        assert!(restore_redacted(&mut orphan, Some(&previous)).is_err());
        assert!(restore_redacted(&mut orphan, None).is_err());
    }

    /// A rule bound to one sandbox refuses, rather than brokers, anywhere
    /// else its policy is copied to.
    #[test]
    fn a_bound_rule_refuses_outside_its_sandbox() {
        let rule = common::RequestRule {
            bound_sandbox_id: "sbx_a".into(),
            expires_at_unix_ms: 42,
            ..header("api.example.com", "Authorization", "Bearer t")
        };
        let home = load_rule(&rule, "sbx_a");
        assert!(matches!(home.action, proxypolicy::Action::SetHeaders(_)));
        assert_eq!(home.expires_at_unix_ms, 42);

        let fork = load_rule(&rule, "sbx_b");
        assert!(matches!(fork.action, proxypolicy::Action::Refuse(_)));
        assert_eq!(fork.domain, "api.example.com");
        assert_eq!(fork.expires_at_unix_ms, 42);

        let unbound = common::RequestRule {
            bound_sandbox_id: String::new(),
            ..rule
        };
        assert!(matches!(
            load_rule(&unbound, "sbx_b").action,
            proxypolicy::Action::SetHeaders(_)
        ));
    }
}

#[cfg(test)]
mod follow_tests {
    use super::*;
    use guestpb::feed_frame::Output as Fed;

    fn logs(name: &str) -> std::sync::Arc<crate::cmdlogs::CommandLogs> {
        let dir = std::env::temp_dir().join(format!("burrow-follow-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::sync::Arc::new(crate::cmdlogs::CommandLogs::new(&dir, Default::default()))
    }

    fn fed(at: u64, output: Fed) -> guestpb::FeedFrame {
        guestpb::FeedFrame {
            seq: 0,
            command_id: "cmd_1".into(),
            at,
            output: Some(output),
            log_max_bytes: 0,
            log_max_files: 0,
        }
    }

    async fn collect(stream: BoxStream<api::ExecOutput>) -> Vec<api::exec_output::Output> {
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            stream.map(|msg| msg.unwrap().output.unwrap()).collect(),
        )
        .await
        .expect("the follow ended")
    }

    /// The feed stalled after a checkpoint, so the exit never reached the
    /// log. The guest's own attach says the command is over, and the follow
    /// ends on that rather than waiting for the log forever.
    #[tokio::test]
    async fn a_follow_ends_when_the_guest_reports_an_exit_the_log_never_gets() {
        use api::exec_output::Output;
        use guestpb::exec_output::Output as Guest;
        let logs = logs("stalled");
        logs.append(fed(0, Fed::Stdout(b"before".to_vec())));
        let guest: BoxStream<guestpb::ExecOutput> = Box::pin(tokio_stream::iter(
            [Guest::Stdout(b"after".to_vec()), Guest::ExitCode(3)].map(|output| {
                Ok(guestpb::ExecOutput {
                    output: Some(output),
                })
            }),
        ));
        let outputs = collect(follow(
            std::sync::Weak::new(),
            logs,
            "cmd_1".into(),
            0,
            Some(guest),
            None,
        ))
        .await;
        assert_eq!(
            outputs,
            [Output::Stdout(b"before".to_vec()), Output::ExitCode(3)]
        );
    }

    /// A restored sandbox's guest remembers a finished command; its log came
    /// with it, so the attach replays the output and the exit at once.
    #[tokio::test]
    async fn a_finished_command_replays_from_its_log() {
        use api::exec_output::Output;
        let logs = logs("finished");
        logs.append(fed(0, Fed::Stdout(b"done".to_vec())));
        logs.append(fed(4, Fed::Exit(guestpb::FeedExit { code: 7, signal: 0 })));
        let started = std::time::Instant::now();
        let outputs = collect(follow(
            std::sync::Weak::new(),
            logs,
            "cmd_1".into(),
            0,
            None,
            None,
        ))
        .await;
        assert_eq!(
            outputs,
            [Output::Stdout(b"done".to_vec()), Output::ExitCode(7)]
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }
}
