use std::io::{self, Read, Write};

use neotales_keepass::{KdbxReadLimits, KdbxXml, KeePassDatabase};

const MAX_XML_BYTES: usize = 64 * 1024;
const XML: &[u8] = br#"<KeePassFile><Meta><HistoryMaxItems>-1</HistoryMaxItems><Binaries><Binary ID="9">CQgH</Binary><Binary ID="1">AQID</Binary></Binaries></Meta><Root><Group><UUID>MzMzMzMzMzMzMzMzMzMzMw==</UUID><Name>bridge-group-marker</Name><LastTopVisibleEntry>EREREREREREREREREREREQ==</LastTopVisibleEntry><PreviousParentGroup>IiIiIiIiIiIiIiIiIiIiIg==</PreviousParentGroup><Entry><UUID>BAQEBAQEBAQEBAQEBAQEBA==</UUID><String><Key>Title</Key><Value>title-marker</Value></String><String><Key>URL</Key><Value>https://standard.invalid/synthetic</Value></String><OverrideURL>{USERNAME}@override.invalid</OverrideURL><Binary><Key>attachment</Key><Value Ref="1"/></Binary><History><Entry><UUID>BQUFBQUFBQUFBQUFBQUFBA==</UUID><Binary><Key>attachment</Key><Value Ref="1"/></Binary></Entry></History></Entry></Group></Root></KeePassFile>"#;

fn write_frame(output: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let length = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    output.write_all(&length.to_le_bytes())?;
    output.write_all(bytes)?;
    output.flush()
}

fn read_frame(input: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut prefix = [0u8; 4];
    input.read_exact(&mut prefix)?;
    let length = u32::from_le_bytes(prefix) as usize;
    if length == 0 || length > MAX_XML_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid bounded XML frame",
        ));
    }
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn assert_fixture(database: &KeePassDatabase) -> Result<(), &'static str> {
    let entry = database
        .root
        .entries
        .first()
        .ok_or("missing fixture entry")?;
    if entry.title != "title-marker"
        || database.root.name != "bridge-group-marker"
        || entry.url != "https://standard.invalid/synthetic"
        || entry.override_url != "{USERNAME}@override.invalid"
        || entry.attachments.len() != 1
        || entry.history.len() != 1
        || database.meta.history_max_items != Some(-1)
        || database.root.last_top_visible_entry_id
            != neotales_keepass::KdbxUuid::from_bytes([0x11; 16])
    {
        return Err("fixture semantic mismatch");
    }
    let attachment = entry.attachments[0].reference;
    if database
        .binary_pool
        .get(attachment)
        .map(|record| record.data.as_slice())
        != Some(&[1, 2, 3])
    {
        return Err("fixture attachment mismatch");
    }
    let historical = &entry.history[0];
    if database
        .binary_pool
        .get(historical.attachments[0].reference)
        .map(|record| record.data.as_slice())
        != Some(&[1, 2, 3])
    {
        return Err("fixture history attachment mismatch");
    }
    Ok(())
}

fn run() -> Result<(), ()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if !args.is_empty() && args.as_slice() != [std::ffi::OsStr::new("--self-test")] {
        return Err(());
    }

    let mut stdout = io::stdout().lock();
    let mut stdin = io::stdin().lock();
    write_frame(&mut stdout, XML).map_err(|_| ())?;
    let response = read_frame(&mut stdin).map_err(|_| ())?;
    let parsed = KdbxXml::import(&response, &KdbxReadLimits::default()).map_err(|_| ())?;
    assert_fixture(&parsed).map_err(|_| ())?;

    if args.as_slice() == [std::ffi::OsStr::new("--self-test")] {
        let expected = KdbxXml::import(XML, &KdbxReadLimits::default()).map_err(|_| ())?;
        assert_fixture(&expected).map_err(|_| ())?;
    }
    Ok(())
}

fn main() {
    if run().is_err() {
        // Keep parser details and fixture contents out of process logs.
        let _ = writeln!(io::stderr(), "synthetic XML bridge failed");
        std::process::exit(1);
    }
}
