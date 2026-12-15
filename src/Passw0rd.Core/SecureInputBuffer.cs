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
    internal SecureInputBuffer(ulong id)
    {
        _id = id;
        Length = Math.Max(0, CoreNative.SecureInputLen(id));
    }

    /// <summary>Creates a 13×4 grouped recovery-key buffer stored inside the Rust core.</summary>
    public static SecureInputBuffer CreateRecovery()
    {
        var id = CoreNative.SecureInputNewRecovery();
        if (id == 0)
            throw new CoreException("Could not allocate a secure input buffer.");
        return new SecureInputBuffer(id);
    }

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

    /// <summary>
    /// Inserts one Crockford base32 character into a recovery-key buffer. Returns packed
    /// <c>(group &lt;&lt; 8) | pos</c> on success, <c>-2</c> for an invalid character, or <c>-3</c>
    /// if the group is full.
    /// </summary>
    public int RecoveryInsert(int group, int pos, char c)
    {
        var result = CoreNative.SecureInputRecoveryInsert(Id, (uint)group, (uint)pos, c);
        if (result == -1)
            throw new CoreException("Secure input buffer is no longer available.");
        if (result >= 0)
            RefreshLength();
        return result;
    }

    /// <summary>Deletes one character from a recovery-key buffer (Backspace or Delete).</summary>
    public int RecoveryDelete(int group, int pos, bool forward)
    {
        var result = CoreNative.SecureInputRecoveryDelete(Id, (uint)group, (uint)pos, forward ? 1 : 0);
        if (result < 0)
            throw new CoreException("Secure input buffer is no longer available.");
        RefreshLength();
        return result;
    }

    /// <summary>
    /// Pastes clipboard text directly inside the core into a recovery-key buffer. Returns packed
    /// <c>(group &lt;&lt; 8) | pos</c> on success, <c>-2</c> for invalid characters, or <c>-3</c>
    /// if the pasted text exceeds 52 characters.
    /// </summary>
    public int RecoveryPaste(int startGroup)
    {
        var result = CoreNative.SecureInputRecoveryPaste(Id, (uint)startGroup);
        if (result == -1)
            throw new CoreException("Secure input buffer is no longer available.");
        if (result >= 0)
            RefreshLength();
        return result;
    }

    /// <summary>
    /// Reads a recovery-key group's length (0–4). When <paramref name="revealedOut"/> is empty,
    /// no secret characters cross the FFI boundary.
    /// </summary>
    public unsafe int RecoveryGroup(int group, Span<char> revealedOut = default)
    {
        if (revealedOut.IsEmpty)
        {
            var len = CoreNative.SecureInputRecoveryGroup(Id, (uint)group, 0, null);
            if (len < 0)
                throw new CoreException("Secure input buffer is no longer available.");
            return len;
        }
        if (revealedOut.Length < 4)
            throw new ArgumentException("Destination span must hold at least 4 characters.", nameof(revealedOut));
        fixed (char* dst = revealedOut)
        {
            var len = CoreNative.SecureInputRecoveryGroup(Id, (uint)group, 1, (ushort*)dst);
            if (len < 0)
                throw new CoreException("Secure input buffer is no longer available.");
            return len;
        }
    }

    private void RefreshLength()
    {
        var length = CoreNative.SecureInputLen(Id);
        Update(length);
    }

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
