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

pub fn statusFor(failure: Exception) u32 {
    return switch (failure) {
        error.CallException => 1,
        error.UnsupportedException => 2,
        error.CapacityException => 3,
        error.DataException => 4,
        error.IntegrityException => 5,
        error.IoException => 6,
        error.ResourceException => 7,
        error.InternalException => 8,
    };
}
