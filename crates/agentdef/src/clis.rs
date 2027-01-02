//! The approved command line programs (`clis.toml`).

use std::sync::LazyLock;

use serde::Deserialize;

use crate::definition::Rule;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Cli {
    pub name: String,
    pub about: String,
    pub version: String,
    /// The site it talks to; blank when it needs none of its own.
    pub host: String,
    /// The environment variable it reads its key from; blank when it does not sign in.
    pub key: String,
    /// Variables an agent may set.
    pub settings: Vec<String>,
    pub reads: Vec<Rule>,
}

#[derive(Deserialize)]
struct File {
    cli: Vec<Cli>,
}

/// What a program gets in place of a key.
pub const STAND_IN: &str = "signed-in-by-modlix";

static ALL: LazyLock<Vec<Cli>> =
    LazyLock::new(|| toml::from_str::<File>(include_str!("../clis.toml")).expect("clis.toml is checked by a test").cli);

pub fn find(name: &str) -> Option<&'static Cli> {
    ALL.iter().find(|c| c.name == name)
}

pub fn names() -> Vec<&'static str> {
    ALL.iter().map(|c| c.name.as_str()).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_list_is_readable() {
        assert!(super::find("gh").is_some_and(|c| c.key == "GH_TOKEN" && c.reads.len() == 1));
        assert!(super::find("bash").is_none());
    }
}
