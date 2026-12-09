using Passw0rd.Core.Interop;
using Passw0rd.Core.Protocol;

namespace Passw0rd.Core;

/// <summary>
/// Text typed by the user that lives only in the core's memory. The shell forwards keystrokes
/// one UTF-16 code unit at a time and learns nothing but the character count, so master passwords,
/// PINs and recovery keys never become .NET strings. Requests reference it via <see cref="Ref"/>.
/// </summary>
public sealed class SecureInputBuffer : IDisposable
{
    private ulong _id;

    public SecureInputBuffer()
    {
        _id = CoreNative.SecureInputNew();
        if (_id == 0)
            throw new CoreException("Could not allocate a secure input buffer.");
    }

    /// <summary>Takes ownership of a buffer the core filled (the secure desktop prompt).</summary>
    internal SecureInputBuffer(ulong id) => _id = id;

    /// <summary>Number of characters typed (for drawing bullets).</summary>
    public int Length { get; private set; }

    public bool IsEmpty => Length == 0;

    /// <summary>Raised whenever <see cref="Length"/> changes.</summary>
    public event EventHandler? Changed;

    public SecureInputRef Ref => new() { Id = Id };

    private ulong Id => _id != 0 ? _id : throw new ObjectDisposedException(nameof(SecureInputBuffer));

    public void Append(char c) => Update(CoreNative.SecureInputPush(Id, c));

    public void Backspace() => Update(CoreNative.SecureInputPop(Id));

    public void Clear() => Update(CoreNative.SecureInputClear(Id));

    /// <summary>Appends the clipboard's text; the core reads the clipboard itself.</summary>
    public void Paste() => Update(CoreNative.SecureInputPaste(Id));

    /// <summary>Constant-time comparison inside the core (e.g. "confirm password").</summary>
    public bool SameTextAs(SecureInputBuffer other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return CoreNative.SecureInputEquals(Id, other.Id) == 1;
    }

    private void Update(int length)
    {
        if (length < 0)
            throw new CoreException("Secure input buffer is no longer available.");
        if (length != Length)
        {
            Length = length;
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    public void Dispose()
    {
        var id = Interlocked.Exchange(ref _id, 0);
        if (id != 0)
            _ = CoreNative.SecureInputFree(id);
    }
}
