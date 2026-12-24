const std = @import("std");

const block = @import("block.zig");
const btree = @import("btree.zig");
const layout = @import("layout.zig");

pub const Exception = layout.Exception;

const key_size = 16;
const value_size = 16;

pub fn rootAt(image: block.Image, paddr: u64) Exception!u64 {
    const bytes = try image.block(paddr);
    const header = try block.Header.parse(bytes);
    if (header.kind != .object_map or header.storage != .physical) return error.DataException;
    if (header.oid != paddr) return error.DataException;
    if (layout.readU32(bytes, layout.object_map.tree_type) !=
        layout.storage_physical | layout.kind.btree) return error.DataException;
    return layout.readU64(bytes, layout.object_map.tree_oid);
}

pub fn lookup(image: block.Image, root_paddr: u64, oid: u64, max_xid: u64) Exception!?u64 {
    var footer = btree.Footer{ .flags = 0, .node_size = 0, .key_size = key_size, .val_size = value_size };
    var have_footer = false;
    var paddr = root_paddr;
    var guard: u32 = 0;
    while (true) {
        if (guard >= layout.max_tree_depth) return error.DataException;
        guard += 1;
        const node = try btree.Node.parse(try image.block(paddr), layout.kind.object_map);
        if (node.header.storage != .physical) return error.DataException;
        if (!have_footer) {
            if (!node.isRoot()) return error.DataException;
            footer = try node.footer();
            if (footer.flags & layout.tree.physical_flag == 0) return error.DataException;
            have_footer = true;
        } else if (node.isRoot()) {
            return error.DataException;
        }
        if (node.isLeaf()) {
            var best: ?u64 = null;
            var best_xid: u64 = 0;
            var index: u32 = 0;
            while (index < node.key_count) : (index += 1) {
                const key = try node.key(index, footer);
                if (key.len < key_size or layout.readU64(key, 0) != oid) continue;
                const key_xid = layout.readU64(key, 8);
                if (key_xid > max_xid) continue;
                if (best != null and key_xid <= best_xid) continue;
                const value = try node.value(index, footer);
                if (value.len < value_size) return error.DataException;
                best = layout.readU64(value, 8);
                best_xid = key_xid;
            }
            return best;
        }
        if (node.key_count == 0) return error.DataException;
        var index = node.key_count;
        while (index > 0) {
            index -= 1;
            const key = try node.key(index, footer);
            if (key.len < key_size) return error.DataException;
            const key_oid = layout.readU64(key, 0);
            if (key_oid < oid or (key_oid == oid and layout.readU64(key, 8) <= max_xid) or index == 0) {
                const value = try node.value(index, footer);
                if (value.len < layout.node.branch_value_size) return error.DataException;
                paddr = layout.readU64(value, 0);
                break;
            }
        }
    }
}
