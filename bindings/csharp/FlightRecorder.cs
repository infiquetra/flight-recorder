using System;
using System.Runtime.InteropServices;
using System.Text;

namespace FlightRecorder.Bindings
{
    public enum FlightRecorderMode : int
    {
        Off = 0,
        Metadata = 1,
        Full = 2
    }

    public enum FlightFfiStatus : int
    {
        Ok = 0,
        NullPointer = -1,
        InvalidUtf8 = -2,
        InvalidIdentifier = -3,
        InvalidArgument = -4,
        InvalidJson = -5,
        TooLarge = -6,
        Closed = -7,
        NotQueued = -8,
        Storage = -9,
        Timeout = -10,
        PanicCaught = -11,
        RedactionViolation = -12
    }

    internal static class Native
    {
        [DllImport("flight_ffi", EntryPoint = "flight_ffi_abi_version", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl)]
        internal static extern uint flight_ffi_abi_version();

        [DllImport("flight_ffi", EntryPoint = "flight_ffi_open", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl)]
        internal static extern FlightFfiStatus flight_ffi_open(
            [In] byte[] root, UIntPtr root_len, int mode, out FlightRecorderSafeHandle out_handle);

        [DllImport("flight_ffi", EntryPoint = "flight_ffi_enqueue", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl)]
        internal static extern FlightFfiStatus flight_ffi_enqueue(
            FlightRecorderSafeHandle handle, [In] byte[] name, UIntPtr name_len,
            [In] byte[] fields_json, UIntPtr fields_len, out ulong out_seq);

        [DllImport("flight_ffi", EntryPoint = "flight_ffi_masked_input", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl)]
        internal static extern FlightFfiStatus flight_ffi_masked_input(
            FlightRecorderSafeHandle handle, UIntPtr len_after, out ulong out_seq);

        [DllImport("flight_ffi", EntryPoint = "flight_ffi_flush", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl)]
        internal static extern FlightFfiStatus flight_ffi_flush(FlightRecorderSafeHandle handle, uint timeout_ms);

        [DllImport("flight_ffi", EntryPoint = "flight_ffi_finish", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl)]
        internal static extern FlightFfiStatus flight_ffi_finish(FlightRecorderSafeHandle handle, int exit_code);

        [DllImport("flight_ffi", EntryPoint = "flight_ffi_free", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl)]
        internal static extern FlightFfiStatus flight_ffi_free(IntPtr handle);

        [DllImport("flight_ffi", EntryPoint = "flight_ffi_last_error", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr flight_ffi_last_error();
    }

    internal sealed class FlightRecorderSafeHandle : SafeHandle
    {
        public FlightRecorderSafeHandle() : base(IntPtr.Zero, true) { }
        public override bool IsInvalid { get { return handle == IntPtr.Zero; } }

        protected override bool ReleaseHandle()
        {
            // Native free consumes ownership even if it reports a storage error.
            try { return Native.flight_ffi_free(handle) == FlightFfiStatus.Ok; }
            catch { return false; }
        }
    }

    public sealed class FlightRecorderException : Exception
    {
        public FlightFfiStatus Status { get; private set; }

        internal FlightRecorderException(FlightFfiStatus status, string message) : base(message)
        {
            Status = status;
        }
    }

    /// <summary>Owns one native recording. Use a using block to drain and close it.</summary>
    public sealed class FlightRecorder : IDisposable
    {
        public const uint AbiVersion = 1;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        private readonly object gate = new object();
        private readonly FlightRecorderSafeHandle handle;
        private bool finished;

        public FlightRecorder(string root, FlightRecorderMode mode)
        {
            if (Native.flight_ffi_abi_version() != AbiVersion)
                throw new NotSupportedException("Unsupported Flight Recorder interface version.");
            UIntPtr length;
            byte[] bytes = Encode(root, out length);
            Check(Native.flight_ffi_open(bytes, length, (int)mode, out handle));
        }

        private static byte[] Encode(string text, out UIntPtr length)
        {
            byte[] bytes = Utf8.GetBytes(text);
            length = new UIntPtr((uint)bytes.Length);
            // Give even an empty input a non-null address for native validation.
            return bytes.Length == 0 ? new byte[1] : bytes;
        }

        private static void Check(FlightFfiStatus status)
        {
            if (status != FlightFfiStatus.Ok)
                throw new FlightRecorderException(status, Marshal.PtrToStringAnsi(Native.flight_ffi_last_error()));
        }

        /// <summary>See flight_recorder.h for the allowed JSON fields and length limits.</summary>
        public ulong Enqueue(string name, string fieldsJson = "{}")
        {
            UIntPtr nameLength, fieldsLength;
            byte[] nameBytes = Encode(name, out nameLength);
            byte[] fields = Encode(fieldsJson, out fieldsLength);
            lock (gate)
            {
                ulong sequence;
                Check(Native.flight_ffi_enqueue(handle, nameBytes, nameLength, fields, fieldsLength, out sequence));
                return sequence;
            }
        }

        public ulong MaskedInput(ulong lenAfter)
        {
            lock (gate)
            {
                ulong sequence;
                Check(Native.flight_ffi_masked_input(handle, new UIntPtr(lenAfter), out sequence));
                return sequence;
            }
        }

        public void Flush(uint timeoutMs)
        {
            lock (gate) Check(Native.flight_ffi_flush(handle, timeoutMs));
        }

        /// <summary>Drain the recording. The first exit code and result are preserved.</summary>
        public void Finish(int exitCode)
        {
            lock (gate)
            {
                FlightFfiStatus status = Native.flight_ffi_finish(handle, exitCode);
                finished = true;
                Check(status);
            }
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (handle.IsClosed) return;
                try
                {
                    if (!finished) Check(Native.flight_ffi_finish(handle, 0));
                }
                finally { handle.Dispose(); }
            }
        }
    }
}
