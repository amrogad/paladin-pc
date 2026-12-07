fn main() {
    embed_resource::compile("packaging/paladin.rc", embed_resource::NONE).manifest_optional().unwrap();
}
