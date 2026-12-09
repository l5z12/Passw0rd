namespace Passw0rd.Core;

/// <summary>Synchronous status codes of the C ABI (<c>P0Status</c> in passw0rd-ffi).</summary>
public enum CoreStatus
{
    Ok = 0,
    InvalidArgument = -1,
    NotInitialized = -2,
    AlreadyInitialized = -3,
    Panic = -4,
    Decode = -5,
    Internal = -6,
}
