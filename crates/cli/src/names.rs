//! File name handling for sending and receiving.
//!
//! When sending, local names are made to fit the manifest rules ("Manifest" in the protocol
//! spec, PROTOCOL.md) the same way the site does it. Forbidden characters are replaced, names
//! that are too long are shortened, and duplicates are numbered.
//!
//! When receiving, manifest names are mapped to local paths. The core has already rejected
//! names that could escape the target folder. This module deals with what the local file
//! system cannot store. On Windows that means the characters `<>:"|?*`, names ending in a dot
//! or a space, and reserved device names (`CON`, `NUL`, `COM1` and so on, with any extension).

use std::path::{Path, PathBuf};

use runedrop_core::manifest::{MAX_PATH_BYTES, MAX_PATH_DEPTH, MAX_SEGMENT_BYTES};

/// Characters a manifest name may not contain: control characters, backslash, colon, and the
/// Unicode bidi embedding, override and isolate controls (U+202A to U+202E, U+2066 to U+2069).
/// The bidi controls can make a name display with a fake extension.
fn forbidden(c: char) -> bool {
    c.is_control() || c == '\\' || c == ':' || bidi(c)
}

/// The Unicode bidi embedding, override and isolate controls.
fn bidi(c: char) -> bool {
    ('\u{202A}'..='\u{202E}').contains(&c) || ('\u{2066}'..='\u{2069}').contains(&c)
}

/// Truncates `text` to at most `limit` bytes, on a char boundary.
fn clip(text: &str, limit: usize) -> &str {
    let mut end = 0;
    for (at, c) in text.char_indices() {
        if at + c.len_utf8() > limit {
            break;
        }
        end = at + c.len_utf8();
    }
    &text[..end]
}

/// Byte index of the dot that starts the extension, if the extension (dot included) is at most
/// 16 bytes. A leading dot, as in `.bashrc`, does not start one.
fn extension_at(name: &str) -> Option<usize> {
    name.rfind('.')
        .filter(|&dot| dot > 0 && name.len() - dot <= 16)
}

/// Shortens `segment` to at most `limit` bytes by cutting the stem and keeping the extension.
/// A stem cut to nothing becomes `_`.
fn shorten(segment: &str, limit: usize) -> String {
    if segment.len() <= limit {
        return segment.to_owned();
    }
    let (stem, extension) = match extension_at(segment) {
        Some(dot) => segment.split_at(dot),
        None => (segment, ""),
    };
    let stem = clip(stem, limit.saturating_sub(extension.len()));
    format!("{}{extension}", if stem.is_empty() { "_" } else { stem })
}

/// One path segment with forbidden characters replaced by `_`. An empty segment, `.` and `..`
/// become `_`, and the result is shortened to `MAX_SEGMENT_BYTES`.
fn clean_segment(segment: &str) -> String {
    let cleaned: String = segment
        .chars()
        .map(|c| if forbidden(c) { '_' } else { c })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return "_".to_owned();
    }
    shorten(&cleaned, MAX_SEGMENT_BYTES)
}

/// Cleans a `/`-separated relative path until the manifest accepts it.
///
/// Empty segments are dropped and each segment is cleaned. A path deeper than `MAX_PATH_DEPTH`
/// is flattened. If the path is still over `MAX_PATH_BYTES`, leading folders are dropped and
/// then the file name is shortened.
pub fn clean_path(path: &str) -> String {
    let mut segments: Vec<String> = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(clean_segment)
        .collect();
    if segments.is_empty() {
        segments.push("_".to_owned());
    }
    if segments.len() > MAX_PATH_DEPTH {
        // Too deep: keep the outer folders and join the rest into the file name with `_`.
        let rest = segments.split_off(MAX_PATH_DEPTH - 1).join("_");
        segments.push(clean_segment(&rest));
    }
    while segments.join("/").len() > MAX_PATH_BYTES && segments.len() > 1 {
        segments.remove(0);
    }
    let last = segments.len() - 1;
    let before = segments[..last].join("/").len() + usize::from(last > 0);
    let room = MAX_PATH_BYTES.saturating_sub(before).min(MAX_SEGMENT_BYTES);
    segments[last] = shorten(&segments[last], room);
    segments.join("/")
}

/// `path` with ` (n)` added before the file name's extension, so `report.pdf` and 2 give
/// `report (2).pdf`. The stem is shortened if needed to stay within `MAX_SEGMENT_BYTES`.
pub fn numbered(path: &str, n: usize) -> String {
    let (folder, name) = match path.rfind('/') {
        Some(slash) => path.split_at(slash + 1),
        None => ("", path),
    };
    let suffix = format!(" ({n})");
    let (stem, extension) = match extension_at(name) {
        Some(dot) => name.split_at(dot),
        None => (name, ""),
    };
    let stem = shorten(
        stem,
        MAX_SEGMENT_BYTES.saturating_sub(suffix.len() + extension.len()),
    );
    format!("{folder}{stem}{suffix}{extension}")
}

/// Cleans each path and numbers duplicates so that no two names match case-insensitively. The
/// manifest requires this because many file systems cannot hold `A.txt` next to `a.txt`.
pub fn unique_names(paths: &[String]) -> Vec<String> {
    let mut taken = std::collections::HashSet::new();
    // Next number to try for each name, so a thousand files with the same name do not each
    // count up from 2.
    let mut resume = std::collections::HashMap::new();
    paths
        .iter()
        .map(|path| {
            let base = clean_path(path);
            let folded = base.to_lowercase();
            let mut candidate = base.clone();
            let mut n = resume.get(&folded).copied().unwrap_or(2);
            while taken.contains(&candidate.to_lowercase()) {
                candidate = clean_path(&numbered(&base, n));
                n += 1;
            }
            resume.insert(folded, n);
            taken.insert(candidate.to_lowercase());
            candidate
        })
        .collect()
}

/// Whether `name` is valid as is for a file or folder in My files: a single segment that
/// cleaning would leave unchanged.
pub fn fits_as_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && clean_segment(name) == name
}

/// `media_type` if it is 1 to 127 bytes of printable ASCII with no spaces, otherwise `None`.
pub fn clean_type(media_type: &str) -> Option<String> {
    (!media_type.is_empty()
        && media_type.len() <= 127
        && media_type.bytes().all(|b| (0x21..=0x7e).contains(&b)))
    .then(|| media_type.to_owned())
}

/// MIME type from a file name's extension, for the few formats the site's download page can
/// show directly. `None` for anything else, which leaves the type out of the manifest.
pub fn guess_type(name: &str) -> Option<&'static str> {
    let extension = name.rsplit_once('.')?.1.to_ascii_lowercase();
    Some(match extension.as_str() {
        "txt" | "log" | "md" => "text/plain",
        "json" => "application/json",
        "csv" => "text/csv",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "zip" => "application/zip",
        _ => return None,
    })
}

/// Names Windows reserves for devices. They are reserved in every folder, with any extension,
/// in any case.
const DEVICES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Adapts one segment to the local file system. With `windows` set it replaces `<>:"|?*` with
/// `_`, strips trailing dots and spaces, and puts `_` in front of a reserved device name.
/// Otherwise the segment is returned unchanged.
fn local_segment(segment: &str, windows: bool) -> String {
    if !windows {
        return segment.to_owned();
    }
    let mut name: String = segment
        .chars()
        .map(|c| if "<>:\"|?*".contains(c) { '_' } else { c })
        .collect();
    while name.ends_with(['.', ' ']) {
        name.pop();
    }
    let stem = name.split('.').next().unwrap_or("").trim_end();
    if DEVICES
        .iter()
        .any(|device| stem.eq_ignore_ascii_case(device))
    {
        name.insert(0, '_');
    }
    if name.is_empty() {
        name.push('_');
    }
    name
}

/// The local path below `folder` for the manifest path `path`, or `None` if it cannot be
/// written safely.
///
/// The core already rejects absolute paths, `..` segments, backslashes and colons. This adapts
/// each segment to the local file system and checks again that the result stays below `folder`,
/// as a second line of defence against path traversal.
pub fn local_path(folder: &Path, path: &str, windows: bool) -> Option<PathBuf> {
    let mut out = folder.to_path_buf();
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || forbidden_locally(segment) {
            return None;
        }
        out.push(local_segment(segment, windows));
    }
    out.starts_with(folder).then_some(out)
}

/// A name as it is safe to print: control characters and the bidi controls are written out as
/// `\u{..}` escapes, so a name cannot move the cursor, recolour the terminal or reorder what
/// is shown around it.
pub fn shown(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_control() || bidi(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether a segment holds something never passed to a file system, whatever the manifest
/// says: `/`, `\`, NUL, or any character [`forbidden`] rejects.
fn forbidden_locally(segment: &str) -> bool {
    segment.contains(['/', '\\', '\0']) || segment.chars().any(forbidden)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_cleaned_as_the_site_cleans_them() {
        assert_eq!(clean_path("a/b/c.txt"), "a/b/c.txt");
        assert_eq!(clean_path("/a//b/"), "a/b");
        assert_eq!(clean_path("a:b\\c\u{202E}d.txt"), "a_b_c_d.txt");
        assert_eq!(clean_path("../.."), "_/_");
        assert_eq!(clean_path(""), "_");
        let long = format!("{}.txt", "x".repeat(300));
        let cleaned = clean_path(&long);
        assert_eq!(cleaned.len(), MAX_SEGMENT_BYTES);
        assert!(cleaned.ends_with(".txt"));
        // Shortening never splits a multi-byte character.
        let wide = "\u{e9}".repeat(200);
        assert!(clean_path(&wide).len() <= MAX_SEGMENT_BYTES);
        // Segments past the depth limit are folded into the file name.
        let deep = (0..20).map(|n| n.to_string()).collect::<Vec<_>>().join("/");
        assert_eq!(clean_path(&deep).split('/').count(), MAX_PATH_DEPTH);
        assert!(clean_path(&deep).ends_with("/15_16_17_18_19"));
    }

    #[test]
    fn a_numbered_name_still_fits() {
        assert_eq!(numbered("report.pdf", 2), "report (2).pdf");
        assert_eq!(numbered("Work", 3), "Work (3)");
        for name in [
            format!("{}.pdf", "x".repeat(MAX_SEGMENT_BYTES - 4)),
            "\u{e9}".repeat(MAX_SEGMENT_BYTES / 2),
            format!("x.{}", "y".repeat(MAX_SEGMENT_BYTES - 2)),
        ] {
            assert!(fits_as_name(&name), "{name}");
            let next = numbered(&name, 12);
            assert!(next.len() <= MAX_SEGMENT_BYTES, "{next}");
            assert!(fits_as_name(&next), "{next}");
            assert!(next.contains(" (12)"), "{next}");
        }
    }

    #[test]
    fn duplicates_are_numbered_without_regard_to_case() {
        let names: Vec<String> = ["a.txt", "A.TXT", "a.txt", "a (2).txt", "dir/a.txt"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            unique_names(&names),
            [
                "a.txt",
                "A (2).TXT",
                "a (3).txt",
                "a (2) (2).txt",
                "dir/a.txt"
            ]
        );
    }

    #[test]
    fn a_name_in_my_files_is_one_clean_segment() {
        assert!(fits_as_name("report.pdf"));
        for name in ["", "a/b", "a:b", "..", "."] {
            assert!(!fits_as_name(name), "{name}");
        }
        assert_eq!(clean_type("text/plain").as_deref(), Some("text/plain"));
        assert_eq!(clean_type("text plain"), None);
        assert_eq!(guess_type("Movie.MP4"), Some("video/mp4"));
        assert_eq!(guess_type("noextension"), None);
    }

    #[test]
    fn a_name_is_printed_without_what_a_terminal_would_act_on() {
        assert_eq!(shown("photos/a b.txt"), "photos/a b.txt");
        assert_eq!(shown("C:\\x"), "C:\\x");
        assert_eq!(shown("a\u{1b}[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(shown("a\rb\n"), "a\\u{d}b\\u{a}");
        assert_eq!(shown("exe.\u{202E}fdp"), "exe.\\u{202e}fdp");
        assert_eq!(shown("\u{2066}x\u{9b}"), "\\u{2066}x\\u{9b}");
    }

    #[test]
    fn a_file_is_written_below_the_folder_under_a_name_this_system_can_hold() {
        let folder = Path::new("out");
        assert_eq!(
            local_path(folder, "a/b.txt", false),
            Some(folder.join("a").join("b.txt"))
        );
        assert_eq!(
            local_path(folder, "con.txt", true),
            Some(folder.join("_con.txt"))
        );
        assert_eq!(
            local_path(folder, "Lpt1 .tar.gz", true),
            Some(folder.join("_Lpt1 .tar.gz"))
        );
        assert_eq!(
            local_path(folder, "what? <now>.  ", true),
            Some(folder.join("what_ _now_"))
        );
        assert_eq!(
            local_path(folder, "con.txt", false),
            Some(folder.join("con.txt"))
        );
        for path in [
            "../x",
            "a/../../x",
            "/etc/passwd",
            "a//b",
            "a\\b",
            "C:x",
            "a/./b",
            "a\0b",
        ] {
            assert_eq!(local_path(folder, path, true), None, "{path}");
            assert_eq!(local_path(folder, path, false), None, "{path}");
        }
    }
}
