pub const Exception = error{
    CallException,
    UnsupportedException,
    CapacityException,
    DataException,
    IntegrityException,
    IoException,
    ResourceException,
    InternalException,
};

pub fn fromStd(err: anyerror) Exception {
    return switch (err) {
        error.OutOfMemory, error.WriteFailed => error.CapacityException,
        else => error.DataException,
    };
}
