//! `senders-cli paste` — encrypt text from stdin and upload it, the CLI side
//! of the web page's text mode.
//!
//! `dmesg | senders-cli paste` prints a link that opens to the text itself in
//! the browser. To the server it is an upload like any other: the name and
//! type that make it a paste are inside the encrypted metadata.

use crate::cli::PasteArgs;
use crate::commands::upload;
use crate::progress::Mode;
use anyhow::Context as _;
use reqwest::{Client, Url};
use senders_proto::FileMetadata;

/// Read all of stdin, then upload it as a single text share.
///
/// Stdin is buffered whole because the record count, and with it the upload
/// size the server checks, has to be known before the first byte is sent. A
/// paste is meant to be small; a large file is what `upload` is for.
pub async fn run(
    client: &Client,
    base: &Url,
    args: PasteArgs,
    progress: Mode,
) -> anyhow::Result<()> {
    // `std`'s stdin on a blocking thread rather than tokio's, which would
    // need tokio's `io-std` feature for this one read.
    let text = tokio::task::spawn_blocking(|| {
        let mut text = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin().lock(), &mut text).map(|_| text)
    })
    .await
    .context("reading stdin")?
    .context("reading stdin")?;
    anyhow::ensure!(!text.is_empty(), "nothing to paste: stdin was empty");

    let metadata = FileMetadata {
        name: args.name,
        mime: args.mime,
        size: u64::try_from(text.len()).context("paste too large")?,
    };
    upload::send(
        client,
        base,
        std::io::Cursor::new(text),
        metadata,
        &args.share,
        progress,
    )
    .await
}
