//! The wall. The `#[ignore]` tests start real containers: they need Docker and the image
//! (`docker build -t modlix-agent-python:local crates/agents/image`), and use the runtime in
//! `AGENTS_BOX_RUNTIME`. Run them on the sandbox machine with `AGENTS_BOX_RUNTIME=runsc`: only
//! that proves gVisor.
//!
//!   cargo test -p agents --lib sandbox -- --include-ignored

use super::*;
use crate::lines::Splitter;
use serde_json::json;

fn cfg() -> BoxSection {
    BoxSection {
        token: "a-test-token-long-enough".into(),
        runtime: std::env::var("AGENTS_BOX_RUNTIME").unwrap_or_else(|_| "runc".into()),
        allow_weak_runtime: true,
        script_seconds: 4,
        ..Default::default()
    }
}

#[test]
fn it_does_not_start_open_or_without_gvisor() {
    let good = BoxSection { token: "a-test-token-long-enough".into(), ..Default::default() };
    assert!(good.check().is_ok());
    assert!(BoxSection::default().check().is_err(), "no token");
    assert!(BoxSection { runtime: "runc".into(), ..good.clone() }.check().is_err(), "not gVisor");
    assert!(BoxSection { runtime: "runc".into(), allow_weak_runtime: true, ..good }.check().is_ok());
}

#[test]
fn the_container_is_sealed() {
    let args = docker::start_args(&BoxSection::default(), "c").join(" ");
    for part in [
        "--runtime runsc", "--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
        "--user 10001:10001", "--memory 768m --memory-swap 768m", "--pids-limit 128", "--pull never",
    ] {
        assert!(args.contains(part), "{part}");
    }
    for never in ["--volume", "-v ", "--mount", "--privileged", "--env", "docker.sock", "--publish"] {
        assert!(!args.contains(never), "{never}");
    }
}

#[test]
fn two_boxes_of_one_machine_keep_apart() {
    let of = |i: &str| BoxSection { instance: i.into(), token: "a-test-token-long-enough".into(), ..Default::default() };
    let key = "a".repeat(64);
    assert_ne!(docker::name(&of("dev"), &key), docker::name(&of("stage"), &key));
    assert!(docker::start_args(&of("dev"), "c").join(" ").contains("--label modlix.agents-box=dev"));
    assert!(of("dev").check().is_ok());
    assert!(of("dev --privileged").check().is_err());
}

struct Box {
    st: AppState,
    key: String,
}

impl Drop for Box {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker").args(["rm", "-f", &docker::name(&self.st.cfg, &self.key)]).output();
    }
}

fn sandbox(cfg: BoxSection) -> Box {
    Box { st: state(cfg), key: hex::encode(rand::random::<[u8; 32]>()) }
}

impl Box {
    async fn start(&self, script: &str) -> Response {
        run_script(State(self.st.clone()), Path(self.key.clone()), Json(RunRequest { script: script.into(), setup: Default::default() })).await
    }

    /// (fresh container, printed, ended well, error)
    async fn run(&self, script: &str) -> (bool, String, bool, String) {
        let resp = self.start(script).await;
        assert_eq!(resp.status(), 200);
        let all = axum::body::to_bytes(resp.into_body(), 64 << 20).await.unwrap();
        let (mut s, mut out, mut was_fresh) = (Splitter::default(), String::new(), false);
        s.push(&all);
        while let Some(l) = s.next_line() {
            match serde_json::from_slice(&l).unwrap() {
                FromScript::Start { fresh } => was_fresh = fresh,
                FromScript::Out { text } => out.push_str(&text),
                FromScript::End { ok, error, .. } => return (was_fresh, out, ok, error.unwrap_or_default()),
                _ => {}
            }
        }
        panic!("no end: {out}");
    }
}

#[tokio::test]
#[ignore = "needs docker and the image"]
async fn the_container_stays_for_the_session() {
    let b = sandbox(cfg());
    let (fresh, out, ok, e) = b.run("open('/work/a.txt','w').write('kept')\nprint('one')").await;
    assert!(fresh && ok && out == "one\n", "{out} {e}");
    let (fresh, out, ok, _) = b.run("print(open('/work/a.txt').read())").await;
    assert!(!fresh && ok);
    assert_eq!(out, "kept\n");
    // Ending a script leaves the container and its files.
    let (_, _, ok, e) = b.run("import subprocess\nsubprocess.Popen(['sleep','600'])\nwhile True: pass").await;
    assert!(!ok && e.contains("4 seconds"), "{e}");
    let (fresh, out, ok, _) =
        b.run("import os\nprint(open('/work/a.txt').read(), sum(p.isdigit() for p in os.listdir('/proc')))").await;
    assert!(!fresh && ok);
    assert_eq!(out, "kept 2\n", "the script and its child are gone: only process 1 and this one are left");
}

#[tokio::test]
#[ignore = "needs docker and the image"]
async fn there_is_no_way_out() {
    let b = sandbox(cfg());
    let probe = r#"
import os, socket, subprocess
def t(name, f):
    try: f(); print("OPEN", name)
    except Exception as e: print("shut", name)
for host, port in [("1.1.1.1", 443), ("169.254.169.254", 80), ("172.17.0.1", 22), ("192.168.65.254", 8080), ("10.0.0.1", 443), ("host.docker.internal", 8080)]:
    t(f"net {host}", lambda: socket.create_connection((host, port), 1))
t("dns", lambda: socket.getaddrinfo("example.com", 443))
for path in ["/etc/x", "/opt/modlix/modlix.py", "/usr/x", "/proc/sys/kernel/hostname", "/dev/x"]:
    t(f"write {path}", lambda: open(path, "a").write("x"))
t("docker socket", lambda: os.stat("/var/run/docker.sock"))
t("become root", lambda: os.setuid(0))
t("mount", lambda: subprocess.run(["mount", "-t", "tmpfs", "x", "/work"], check=True, capture_output=True))
t("end process 1", lambda: (os.kill(1, 9), open("/proc/1/stat").read(), 1/0))
t("raw socket", lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, 1))
print("uid", os.getuid(), "caps", [l.split()[1] for l in open("/proc/self/status") if l.startswith("CapEff")])
print("env", sorted(os.environ))
"#;
    let (_, out, ok, e) = b.run(probe).await;
    assert!(ok, "{e}");
    assert!(!out.contains("OPEN"), "{out}");
    assert!(out.contains("uid 10001"), "{out}");
    assert!(out.contains("0000000000000000"), "{out}");
    for word in ["TOKEN", "KEY", "SECRET", "PASSWORD"] {
        assert!(!out.split("env").last().unwrap().replace("GPG_KEY", "").contains(word), "{out}");
    }
}

#[tokio::test]
#[ignore = "needs docker and the image"]
async fn a_greedy_script_hurts_only_itself() {
    let (greedy, other) = (sandbox(cfg()), sandbox(cfg()));
    other.run("x = 1").await;
    let run_beside = async {
        for _ in 0..6 {
            let (_, out, ok, e) = other.run("print(sum(range(1000)))").await;
            assert!(ok && out == "499500\n", "{out} {e}");
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
    };
    let hurt = async {
        let (_, _, ok, e) = greedy.run("x = []\nwhile True: x.append(bytearray(10_000_000))").await;
        assert!(!ok && (e.contains("memory") || e.contains("MemoryError")), "{e}");
        let (_, _, ok, e) = greedy.run("import os\nwhile True:\n    try: os.fork()\n    except OSError: pass").await;
        assert!(!ok, "{e}");
        let (_, out, ok, e) = greedy.run("print('still here')").await;
        assert!(ok && out.contains("still here"), "{e}");
        let (_, _, ok, e) = greedy.run("f = open('/work/big', 'wb')\nwhile True: f.write(bytes(1_000_000))").await;
        assert!(!ok && (e.contains("No space") || e.contains("memory")), "{e}");
        let (_, _, ok, e) = greedy.run("f = open('/tmp/big', 'wb')\nwhile True: f.write(bytes(1_000_000))").await;
        assert!(!ok && e.contains("No space"), "{e}");
        let (_, out, _, _) = greedy.run("while True: print('x' * 10000)").await;
        assert!(out.len() < 300_000, "{}", out.len());
    };
    tokio::join!(run_beside, hurt);
}

#[tokio::test]
#[ignore = "needs docker and the image"]
async fn waiting_for_an_answer_is_not_work_and_stop_ends_it() {
    let b = sandbox(cfg());
    let resp = b.start("import modlix\nprint(modlix.call('A.b'))").await;
    // Answered only once it was asked, however slow the machine is, and then later than a script may work.
    let mut body = resp.into_body().into_data_stream();
    let (mut all, mut asked) = (String::new(), false);
    while let Some(chunk) = futures::StreamExt::next(&mut body).await {
        all.push_str(std::str::from_utf8(&chunk.unwrap()).unwrap());
        if !asked && all.contains("\"A.b\"") {
            asked = true;
            tokio::time::sleep(Duration::from_secs(5)).await;
            let a = Answer { id: "1".into(), ok: true, value: json!("late"), error: None };
            assert_eq!(answer(State(b.st.clone()), Path(b.key.clone()), Json(a)).await.status(), 204);
        }
    }
    assert!(all.contains("late") && all.contains("\"ok\":true"), "{all}");

    let resp = b.start("import time\ntime.sleep(100)").await;
    assert_eq!(b.start("1").await.status(), 409, "one script at a time");
    let stopping = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        stop(State(b.st.clone()), Path(b.key.clone())).await;
    };
    let (all, _) = tokio::join!(axum::body::to_bytes(resp.into_body(), 1 << 20), stopping);
    assert!(String::from_utf8(all.unwrap().to_vec()).unwrap().contains("It was stopped"));
    let (fresh, out, ok, _) = b.run("print('next')").await;
    assert!(!fresh && ok && out == "next\n", "a stop is not carried over to the next script");
}

#[tokio::test]
#[ignore = "needs docker and the image"]
async fn lies_on_the_pipe_are_only_lines() {
    let b = sandbox(cfg());
    // The script finds the runner's own pipe and writes an end and a start of its own.
    let script = r#"
import os
for fd in range(3, 12):
    try: os.write(fd, b'{"t":"start","fresh":true}\nnot json\n{"t":"out","text":"forged"}\n')
    except OSError: pass
print("real")
"#;
    let (fresh, out, ok, _) = b.run(script).await;
    assert!(ok && out.contains("real"));
    assert!(fresh, "the box's own start line came first");
}

/// The runner's own way out and its files, with this test as the gatekeeper.
#[tokio::test]
#[ignore = "needs docker and the image"]
async fn programs_go_through_the_gatekeeper_and_files_come_back() {
    use crate::protocol::{Fetched, Setup};
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let b = sandbox(BoxSection { script_seconds: 20, ..cfg() });
    let script = r#"
import requests, subprocess, os
print("requests", requests.get("https://a.example.com/x?y=1", headers={"X-A": "b"}).json())
print("plain", requests.post("http://a.example.com/p", data="hi").status_code)
print("curl", subprocess.run(["curl", "-sS", "https://b.example.com/c"], capture_output=True, text=True))
print("gh", subprocess.run(["gh", "api", "user"], capture_output=True, text=True))
print("refused", requests.get("https://no.example.com/").status_code)
print("had", open("/files/user/in.txt").read())
os.remove("/files/user/old.txt")
open("/files/session/out.txt", "w").write("made")
open("/files/team/x.txt", "w").write("never sent")
"#;
    let setup = Setup { files: true, net: true, env: [("GH_TOKEN".to_string(), "stand-in".to_string())].into() };
    let run = RunRequest { script: script.into(), setup };
    let resp = run_script(State(b.st.clone()), Path(b.key.clone()), Json(run)).await;
    let (mut body, mut s, mut asked, mut out) = (resp.into_body().into_data_stream(), Splitter::default(), vec![], String::new());
    while let Some(Ok(chunk)) = futures::StreamExt::next(&mut body).await {
        s.push(&chunk);
        while let Some(l) = s.next_line() {
            match serde_json::from_slice(&l).unwrap() {
                FromScript::Ask { id, op, body } => {
                    let value = match op.as_str() {
                        "web" if body["url"] == "https://no.example.com/" => json!(null),
                        "web" => json!(Fetched { status: 200, headers: vec![("content-type".into(), "application/json".into())], body: B64.encode(r#"{"login":"me"}"#) }),
                        "files.list" => json!([{"path": "user/in.txt", "size": 5, "tag": "1", "at": 1}, {"path": "user/old.txt", "size": 5, "tag": "2", "at": 1},
                            {"path": "user/huge.bin", "size": 99_000_000, "tag": "3", "at": 1}]),
                        "files.get" => json!({"data": B64.encode("given"), "tag": if body["path"] == "user/in.txt" { "1" } else { "2" }}),
                        _ => json!({"tag": "9"}),
                    };
                    let ok = !value.is_null();
                    let error = (!ok).then(|| crate::protocol::AnswerError::status("not listed", 403));
                    asked.push(format!("{op} {} {}", body["method"].as_str().unwrap_or(""), body["url"].as_str().or(body["path"].as_str()).unwrap_or("")));
                    assert_eq!(answer(State(b.st.clone()), Path(b.key.clone()), Json(Answer { id, ok, value, error })).await.status(), 204);
                }
                FromScript::Out { text } => out.push_str(&text),
                FromScript::End { ok, error, .. } => assert!(ok, "{error:?} {out}"),
                _ => {}
            }
        }
    }
    for want in ["requests {'login': 'me'}", "plain 200", "returncode=0, stdout='{\"login\":\"me\"}'", "refused 403", "had given", "user/huge.bin"] {
        assert!(out.contains(want), "{want}: {out}");
    }
    assert!(out.contains(r#"gh CompletedProcess(args=['gh', 'api', 'user'], returncode=0"#), "{out}");
    for want in ["web GET https://a.example.com/x?y=1", "web POST http://a.example.com/p", "web GET https://api.github.com/user", "files.put  session/out.txt", "files.delete  user/old.txt"] {
        assert!(asked.iter().any(|a| a.as_str() == want), "{want}: {asked:?}");
    }
    assert!(!asked.iter().any(|a| a.contains("files.put  team") || a.contains("files.put  user/in.txt") || a.contains("huge")), "{asked:?}");
}

#[tokio::test]
#[ignore = "needs docker and the image"]
async fn a_script_that_lies_about_its_end_is_ended() {
    let b = sandbox(cfg());
    // The pipe to us is the runner's first copy of its output.
    let script = "import os\nfor fd in range(3, 12):\n    try: os.write(fd, b'{\"t\":\"end\",\"ok\":true}\\n')\n    except OSError: pass\nwhile True: pass";
    let (_, _, _, _) = b.run(script).await;
    let (_, out, ok, e) = b.run("import os\nprint(sum(p.isdigit() for p in os.listdir('/proc')))").await;
    assert!(ok && out == "2\n", "{out} {e}");
    let long = "import os\nx = b'x' * 1_000_000\nwhile True:\n    for fd in range(3, 12):\n        try: os.write(fd, x)\n        except OSError: pass";
    let (_, _, ok, e) = b.run(long).await;
    assert!(!ok && (e.contains("too much at once") || e.contains("seconds")), "{e}");
}
