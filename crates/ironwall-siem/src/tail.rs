// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use ironwall_core::util::sha256_hex;

pub struct Tailer {
    path: PathBuf,
    offset_path: PathBuf,
    offset: u64,
    partial: String,
}

impl Tailer {
    pub fn open(path: PathBuf, state_dir: &Path) -> Self {
        let _ = fs::create_dir_all(state_dir);
        let offset_path = state_dir.join(format!("{}.off", sha256_hex(&path.to_string_lossy())));
        let offset = fs::read_to_string(&offset_path)
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(0);
        Self {
            path,
            offset_path,
            offset,
            partial: String::new(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn poll(&mut self) -> std::io::Result<Vec<String>> {
        let meta = match fs::metadata(&self.path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let len = meta.len();
        if len < self.offset {
            self.offset = 0;
            self.partial.clear();
        }
        if len == self.offset {
            return Ok(Vec::new());
        }
        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(self.offset))?;
        let mut bytes = Vec::new();
        file.take(1024 * 1024).read_to_end(&mut bytes)?;
        self.offset += bytes.len() as u64;
        self.partial.push_str(&String::from_utf8_lossy(&bytes));
        let mut lines = Vec::new();
        while let Some(index) = self.partial.find('\n') {
            let mut line: String = self.partial.drain(..=index).collect();
            if line.ends_with('\n') {
                line.pop();
            }
            if line.ends_with('\r') {
                line.pop();
            }
            if !line.is_empty() {
                lines.push(line);
            }
        }
        if self.partial.len() > 256 * 1024 {
            lines.push(std::mem::take(&mut self.partial));
        }
        Ok(lines)
    }

    pub fn save(&self) -> std::io::Result<()> {
        if let Some(parent) = self.offset_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&self.offset_path, self.offset.to_string())
    }
}
