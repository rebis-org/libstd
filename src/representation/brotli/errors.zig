pub const DecodeError = error{
    UnsupportedException,
    DataException,
    ResourceException,
    CapacityException,
    InternalException,
    IoException,
};

pub const EncodeError = error{
    UnsupportedException,
    DataException,
    ResourceException,
    CapacityException,
    InternalException,
};

pub const Status = error{ NeedInput, NeedDrain } || DecodeError;

pub fn finished(status: Status) DecodeError {
    return switch (status) {
        error.NeedInput, error.NeedDrain => error.DataException,
        else => |err| err,
    };
}
