use std::time::Duration;
// A transient TLS fixture with a private certificate trusted only by this client.
// Never change the system keychain, proxy settings or external networking.
pub(crate) struct Server {
    pub dir: tempfile::TempDir,
    process: std::process::Child,
    pub origin: String,
    pub cert: reqwest::Certificate,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
impl Server {
    pub fn client(&self) -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            .add_root_certificate(self.cert.clone())
            .timeout(Duration::from_secs(2))
    }
    pub fn identity() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let output = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                "key.pem",
                "-out",
                "cert.pem",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1,DNS:profile.example.org,DNS:control.example.org",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
            ])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(output.status.success());
        dir
    }
    pub fn new() -> Self {
        let dir = Self::identity();
        let cert =
            reqwest::Certificate::from_pem(&std::fs::read(dir.path().join("cert.pem")).unwrap())
                .unwrap();
        let mut process = std::process::Command::new("python3")
            .current_dir(dir.path())
            .args(["-c", include_str!("managed_rules/tls_fixture.py")])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut port = String::new();
        use std::io::BufRead;
        std::io::BufReader::new(process.stdout.take().unwrap())
            .read_line(&mut port)
            .unwrap();
        let origin = format!("https://127.0.0.1:{}", port.trim());
        Self {
            dir,
            process,
            origin,
            cert,
        }
    }
}
