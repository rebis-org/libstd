pub const DecodeError = error{
    DataException,
    IntegrityException,
    UnsupportedException,
    ResourceException,
    IoException,
    CapacityException,
};

pub const EncodeError = error{
    CallException,
    CapacityException,
    DataException,
    ResourceException,
    IoException,
    UnsupportedException,
};

pub const TrainError = error{
    CallException,
    CapacityException,
    ResourceException,
};
