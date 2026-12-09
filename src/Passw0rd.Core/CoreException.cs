using Passw0rd.Core.Protocol;

namespace Passw0rd.Core;

/// <summary>
/// Raised when the core rejects a call (<see cref="Status"/>) or answers with an error response
/// (<see cref="Code"/>). Messages never contain secret material.
/// </summary>
public sealed class CoreException : Exception
{
    public CoreException()
    {
    }

    public CoreException(string message)
        : base(message)
    {
    }

    public CoreException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    public CoreException(CoreStatus status, string operation)
        : base($"Core call '{operation}' failed with status {status}.")
    {
        Status = status;
    }

    public CoreException(ErrorCode code, string message)
        : base(message)
    {
        Status = CoreStatus.Ok;
        Code = code;
    }

    /// <summary>Synchronous ABI status, or <see cref="CoreStatus.Ok"/> for error responses.</summary>
    public CoreStatus Status { get; } = CoreStatus.Internal;

    /// <summary>Error code from an error response, if any.</summary>
    public ErrorCode Code { get; } = ErrorCode.Unspecified;
}
