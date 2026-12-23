use std::io::BufRead;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const SCRIPT: &str = include_str!("../tests/https_fixture.py");

pub(crate) struct LoopbackTlsFixture {
    pub dir: PathBuf,
    child: Child,
    pub trusted_base: String,
    pub untrusted_base: String,
    pub http_base: String,
    pub cert: reqwest::Certificate,
}

impl Drop for LoopbackTlsFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl LoopbackTlsFixture {
    fn gen_cert(dir: &std::path::Path, prefix: &str) {
        let out = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                &format!("{prefix}_key.pem"),
                "-out",
                &format!("{prefix}_cert.pem"),
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
            ])
            .current_dir(dir)
            .output()
            .expect("openssl must be available for TLS tests");
        assert!(out.status.success(), "openssl cert generation failed");
    }

    pub(crate) fn start() -> Self {
        let dir = std::env::temp_dir().join(format!("nr-probe-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self::gen_cert(&dir, "trusted");
        Self::gen_cert(&dir, "untrusted");
        let cert =
            reqwest::Certificate::from_pem(&std::fs::read(dir.join("trusted_cert.pem")).unwrap())
                .unwrap();
        let mut child = Command::new(if cfg!(windows) { "python" } else { "python3" })
            .current_dir(&dir)
            .args(["-I", "-c", SCRIPT])
            .stdout(Stdio::piped())
            .spawn()
            .expect("python3 must be available for TLS tests");
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let mut parts = line.split_whitespace();
        let trusted_port = parts.next().unwrap();
        let untrusted_port = parts.next().unwrap();
        let http_port = parts.next().unwrap();
        Self {
            dir,
            child,
            trusted_base: format!("https://127.0.0.1:{trusted_port}"),
            untrusted_base: format!("https://127.0.0.1:{untrusted_port}"),
            http_base: format!("http://127.0.0.1:{http_port}"),
            cert,
        }
    }

    pub(crate) fn strict_client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .add_root_certificate(self.cert.clone())
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap()
    }

    pub(crate) fn traps_log(&self) -> String {
        std::fs::read_to_string(self.dir.join("traps.log")).unwrap_or_default()
    }
}
