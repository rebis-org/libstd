import StdK

let catalog = String(cString: stdk_session_catalog())
guard catalog.hasPrefix("v1:") else {
    fatalError("session catalog does not carry the v1 prefix: \(catalog)")
}
guard catalog.contains("gzip/decode") else {
    fatalError("session catalog lacks the gzip decode pair: \(catalog)")
}
print("swift consumer ok: \(catalog)")
