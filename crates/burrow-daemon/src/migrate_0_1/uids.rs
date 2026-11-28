//! 0.1.0 ran every VMM as one uid, `--jail-uid`, and left warm snapshots
//! readable by it, a Cloud Hypervisor one owned by it. Each sandbox's files
//! go to its own uid, and every warm snapshot back to root alone.

use std::collections::HashSet;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

/// Gives every warm snapshot's files to root, 0600: they are linked into
/// sandboxes, which reach them through burrowd alone. A firmware stays
/// readable, as a VMM boots it.
pub fn secure_warm(data_dir: &Path) {
    let root = crate::warm::warm_root(&crate::template::builds_dir(data_dir));
    let Ok(templates) = std::fs::read_dir(&root) else {
        return;
    };
    for shape in templates
        .flatten()
        .filter_map(|template| std::fs::read_dir(template.path()).ok())
        .flatten()
        .flatten()
    {
        let Ok(files) = std::fs::read_dir(shape.path()) else {
            continue;
        };
        for file in files.flatten() {
            if !file.file_type().is_ok_and(|kind| kind.is_file()) {
                continue;
            }
            let mode = match file.file_name() == crate::boot::FIRMWARE {
                true => 0o644,
                false => 0o600,
            };
            let path = file.path();
            let secured = std::os::unix::fs::lchown(&path, Some(0), Some(0)).and_then(|()| {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            });
            if let Err(err) = secured {
                tracing::warn!(path = %path.display(), %err, "could not give a warm snapshot file to root");
            }
        }
    }
}

/// Gives a recovered sandbox's working directory to the uid and gid of its
/// own, when it is still the shared uid's. What it links from its template or
/// a warm snapshot, root's, is left alone; a writable volume image the shared
/// uid held goes to the sandbox with the rest.
pub async fn reown(workdir: &Path, (uid, gid): (u32, u32)) {
    let Ok(meta) = tokio::fs::metadata(workdir).await else {
        return;
    };
    if meta.uid() == uid {
        return;
    }
    let dir = workdir.to_path_buf();
    let owned = tokio::task::spawn_blocking(move || {
        let mut shared: HashSet<String> = crate::boot::shared();
        for entry in std::fs::read_dir(&dir)?.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_file() && meta.nlink() > 1 && meta.uid() == 0 {
                shared.insert(entry.file_name().to_string_lossy().into_owned());
            }
        }
        crate::sandbox::own_tree(&dir, (uid, gid), &shared)
    })
    .await
    .map_err(std::io::Error::other)
    .and_then(|owned| owned);
    match owned {
        Ok(()) => {
            tracing::info!(workdir = %workdir.display(), uid, "gave a sandbox's files to its own uid")
        }
        Err(err) => {
            tracing::warn!(workdir = %workdir.display(), %err, "could not give a sandbox's files to its own uid")
        }
    }
}
