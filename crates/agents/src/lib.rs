//! Agents that write Python (plan: "Agents that write Python, built in AppBuilder").
//!
//! An app describes an agent: its job, and the functions and storages it may use
//! ([`definition`]). The chat loop (nocode-ai) hands each script the model writes to two units:
//!
//! - `agents-exec` ([`exec`]), beside the other units: the gatekeeper. It knows the person, holds
//!   their sign-in, and decides every request a script makes ([`exec::gate`]). A change waits for
//!   the person's yes.
//! - `agents-box` ([`sandbox`]), on a machine of its own: runs the script in a container with no
//!   network, no keys and no sign-in. It only carries requests back over the connection
//!   agents-exec opened, so that machine needs no way into our network.
//!
//! What the container sends is never trusted: a script can write anything to those pipes, so all
//! checks are in agents-exec.

pub use agentdef::{clis, definition};

pub mod exec;
pub mod lines;
pub mod protocol;
pub mod sandbox;
