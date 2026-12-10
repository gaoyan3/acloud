//! Startup breadcrumbs omit arbitrary error strings and configuration values.
use serde_json::json;
use std::{net::SocketAddr, time::Instant};

pub struct Startup {
    service: &'static str,
    phase: Option<(&'static str, Instant)>,
}
impl Startup {
    pub fn new(service: &'static str) -> Self {
        Self { service, phase: None }
    }

    pub fn phase(&mut self, phase: &'static str) {
        self.finish("ok");
        self.phase = Some((phase, Instant::now()));
        eprintln!("{}", json!({"event":"startup","service":self.service,"phase":phase,"status":"begin"}));
    }

    fn finish(&mut self, status: &'static str) {
        if let Some((phase, since)) = self.phase.take() {
            eprintln!("{}", json!({"event":"startup","service":self.service,"phase":phase,"status":status,
                                  "duration_ms":since.elapsed().as_millis()}));
        }
    }

    pub fn listening(&mut self, addr: SocketAddr) {
        self.finish("ok");
        eprintln!("{}", json!({"event":"startup","service":self.service,"phase":"listener","status":"listening",
                              "address":addr.to_string()}));
    }
}
impl Drop for Startup {
    fn drop(&mut self) { self.finish("failed"); }
}
