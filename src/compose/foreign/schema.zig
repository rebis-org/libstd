const std = @import("std");

const descriptor = @import("descriptor");
const generated = @import("foreign_descriptors");

pub const Constant = descriptor.Constant;
pub const Enumeration = descriptor.Enumeration;
pub const Function = descriptor.Function;
pub const Layout = descriptor.Layout;
pub const Library = descriptor.Library;
pub const Unsupported = descriptor.Unsupported;
pub const table = generated.table;

pub fn libraryCount() usize {
    return table.libraries.len;
}

pub fn findLibrary(id: u32) ?*const Library {
    for (table.libraries) |*library| {
        if (library.id == id) return library;
    }
    return null;
}

pub fn findFunction(library: *const Library, id: u32) ?*const Function {
    for (library.functions) |*function| {
        if (function.id == id) return function;
    }
    return null;
}

pub fn findLayout(library: *const Library, id: u32) ?*const Layout {
    for (library.layouts) |*layout| {
        if (layout.id == id) return layout;
    }
    return null;
}
