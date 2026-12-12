#[cfg(test)]
use neotales_keepass::{
    Attachment, Entry, Field, Group, Kdbx3WriteOptions, KdbxCompression, KdbxCredentials, KdbxFile,
    KdbxReadLimits, KdbxWriteOptions, KeePassDatabase, ProtectedValue,
};
#[cfg(test)]
use std::io::Cursor;

#[cfg(test)]
const FIXTURE_PASSWORD: &str = "interop-only-synthetic-password";
#[cfg(test)]
const MARKER: &str = "synthetic-marker-7f31";

#[cfg(test)]
fn fixture() -> KeePassDatabase {
    let mut database = KeePassDatabase::default();
    let reference = database
        .binary_pool
        .add(b"dummy attachment payload".to_vec(), false);
    let group = database
        .root
        .add_group(Group::new("Synthetic nested group"));
    let mut entry = Entry::new("Synthetic entry");
    entry.username = "fixture-user".into();
    entry.password = ProtectedValue::from_text(MARKER);
    entry.notes = "Harmless interoperability fixture.".into();
    entry
        .fields
        .push(Field::new("fixture-metadata", "metadata-4b28"));
    entry.attachments.push(Attachment {
        name: "dummy.txt".into(),
        reference,
    });
    group.add_entry(entry);
    database
}

#[cfg(test)]
fn produce_kdbx4() -> Vec<u8> {
    let mut bytes = Vec::new();
    KdbxFile::save(
        &fixture(),
        &mut bytes,
        &mut KdbxCredentials::password(FIXTURE_PASSWORD).unwrap(),
        KdbxWriteOptions {
            aes_kdf_rounds: 8,
            ..KdbxWriteOptions::default()
        },
        &KdbxReadLimits::default(),
    )
    .unwrap();
    bytes
}

#[cfg(test)]
fn produce_kdbx3() -> Vec<u8> {
    let mut bytes = Vec::new();
    KdbxFile::save_kdbx3(
        &fixture(),
        &mut bytes,
        &mut KdbxCredentials::password(FIXTURE_PASSWORD).unwrap(),
        Kdbx3WriteOptions {
            aes_kdf_rounds: 8,
            compression: KdbxCompression::None,
            block_bytes: 1024,
        },
        &KdbxReadLimits::default(),
    )
    .unwrap();
    bytes
}

#[cfg(test)]
fn consume(bytes: &[u8]) -> KeePassDatabase {
    KdbxFile::open(Cursor::new(bytes), FIXTURE_PASSWORD).unwrap()
}

#[cfg(test)]
fn assert_fixture(database: &KeePassDatabase) {
    let group = database
        .root
        .groups
        .iter()
        .find(|group| group.name == "Synthetic nested group")
        .unwrap();
    let entry = group
        .entries
        .iter()
        .find(|entry| entry.title == "Synthetic entry")
        .unwrap();
    assert_eq!(entry.username, "fixture-user");
    assert_eq!(entry.notes, "Harmless interoperability fixture.");
    assert!(
        entry
            .password
            .with_revealed_text(|text| text == MARKER)
            .unwrap()
    );
    assert_eq!(
        entry
            .field("fixture-metadata")
            .unwrap()
            .value
            .with_revealed_text(|text| text.to_owned())
            .unwrap(),
        "metadata-4b28"
    );
    assert_eq!(entry.attachments.len(), 1);
    assert_eq!(entry.attachments[0].name, "dummy.txt");
    assert_eq!(
        database
            .binary_pool
            .get(entry.attachments[0].reference)
            .unwrap()
            .data,
        b"dummy attachment payload"
    );
}

#[test]
fn rust_producer_consumer_round_trip_kdbx41_in_memory() {
    let bytes = produce_kdbx4();
    assert_fixture(&consume(&bytes));
}

#[test]
fn rust_producer_consumer_round_trip_kdbx31_in_memory() {
    let bytes = produce_kdbx3();
    assert_fixture(&consume(&bytes));
}

#[test]
fn consumer_rejects_wrong_password_without_disclosing_input() {
    let bytes = produce_kdbx4();
    assert!(
        KdbxFile::load_password(
            bytes.as_slice(),
            "incorrect-fixture-password",
            &KdbxReadLimits::default()
        )
        .is_err()
    );
}

#[test]
fn unknown_xml_extension_is_loaded_but_marks_database_not_lossless() {
    let xml = b"<KeePassFile><Root><Group><Bogus/></Group></Root></KeePassFile>";
    let loaded = neotales_keepass::KdbxXml::import(xml, &KdbxReadLimits::default()).unwrap();
    assert!(!loaded.can_save_losslessly);
}

#[test]
fn legacy_sparse_binary_ids_resolve_current_and_history_by_id() {
    let xml = br#"<KeePassFile><Meta><Binaries>
      <Binary ID="9">CQgH</Binary><Binary ID="1">AQID</Binary>
    </Binaries></Meta><Root><Group><Entry>
      <String><Key>Title</Key><Value>Current</Value></String>
      <Binary><Key>file</Key><Value Ref="1"/></Binary>
      <History><Entry><String><Key>Title</Key><Value>Old</Value></String>
        <Binary><Key>file</Key><Value Ref="1"/></Binary></Entry></History>
    </Entry></Group></Root></KeePassFile>"#;
    let loaded = neotales_keepass::KdbxXml::import(xml, &KdbxReadLimits::default()).unwrap();
    let current = &loaded.root.entries[0];
    let old = &current.history[0];
    for entry in [current, old] {
        let reference = entry.attachments[0].reference;
        assert_eq!(loaded.binary_pool.get(reference).unwrap().data, [1, 2, 3]);
    }
}

#[test]
fn xml_semantics_keep_standard_title_urls_overrides_and_group_references_distinct() {
    let xml = br#"<KeePassFile><Meta><HistoryMaxItems>-1</HistoryMaxItems></Meta>
      <Root><Group><Name>Nested</Name>
      <LastTopVisibleEntry>EREREREREREREREREREREQ==</LastTopVisibleEntry>
      <PreviousParentGroup>IiIiIiIiIiIiIiIiIiIiIg==</PreviousParentGroup>
      <Entry><String><Key>Title</Key><Value>standard-title-marker</Value></String>
      <String><Key>URL</Key><Value>https://standard.invalid/marker</Value></String>
      <OverrideURL>{USERNAME}@override.invalid</OverrideURL>
      <String><Key>Custom</Key><Value ProtectInMemory="True">memory-marker</Value></String>
      <History><Entry><String><Key>Title</Key><Value>history-title-marker</Value></String></Entry></History>
      </Entry></Group></Root></KeePassFile>"#;
    let loaded = neotales_keepass::KdbxXml::import(xml, &KdbxReadLimits::default()).unwrap();
    let nested = &loaded.root;
    assert_eq!(
        nested.last_top_visible_entry_id,
        neotales_keepass::KdbxUuid::from_bytes([0x11; 16])
    );
    assert_eq!(
        nested.previous_parent_group_id,
        neotales_keepass::KdbxUuid::from_bytes([0x22; 16])
    );
    let entry = &nested.entries[0];
    assert_eq!(entry.title, "standard-title-marker");
    assert_eq!(entry.url, "https://standard.invalid/marker");
    assert_eq!(entry.override_url, "{USERNAME}@override.invalid");
    assert!(entry.field("Custom").unwrap().protect_in_memory);
    assert_eq!(entry.history[0].title, "history-title-marker");
    assert_eq!(loaded.meta.history_max_items, Some(-1));

    let output = neotales_keepass::KdbxXml::export(&loaded).unwrap();
    let reread = neotales_keepass::KdbxXml::import(&output, &KdbxReadLimits::default()).unwrap();
    let nested = &reread.root;
    let entry = &nested.entries[0];
    assert_eq!(
        nested.last_top_visible_entry_id,
        neotales_keepass::KdbxUuid::from_bytes([0x11; 16])
    );
    assert_eq!(
        nested.previous_parent_group_id,
        neotales_keepass::KdbxUuid::from_bytes([0x22; 16])
    );
    assert_eq!(entry.url, "https://standard.invalid/marker");
    assert_eq!(entry.override_url, "{USERNAME}@override.invalid");
    assert!(entry.field("Custom").unwrap().protect_in_memory);
    assert_eq!(entry.history[0].title, "history-title-marker");
}
