using System;
using System.Collections.Concurrent;

namespace OWASPDotNetLab.Services
{
    public class LoginAttemptTracker
    {
        private readonly ConcurrentDictionary<string, AttemptInfo> _attempts = new();
        private readonly TimeSpan _lockoutWindow = TimeSpan.FromMinutes(15);
        private readonly TimeSpan _lockoutDuration = TimeSpan.FromMinutes(5);
        private readonly int _maxFailures = 5;

        public bool IsLocked(string key, out bool isLocked)
        {
            if (!_attempts.TryGetValue(key, out var info))
            {
                isLocked = false;
                return false;
            }

            lock (info)
            {
                if (info.LockedUntil.HasValue && info.LockedUntil.Value > DateTime.UtcNow)
                {
                    isLocked = true;
                    return true;
                }

                if (info.LastFailure.HasValue && info.LastFailure.Value.Add(_lockoutWindow) < DateTime.UtcNow)
                {
                    info.FailureCount = 0;
                    info.LockedUntil = null;
                }

                isLocked = false;
                return false;
            }
        }

        public void RecordFailure(string key)
        {
            var info = _attempts.GetOrAdd(key, _ => new AttemptInfo());
            lock (info)
            {
                if (info.LastFailure.HasValue && info.LastFailure.Value.Add(_lockoutWindow) < DateTime.UtcNow)
                {
                    info.FailureCount = 0;
                }

                info.FailureCount++;
                info.LastFailure = DateTime.UtcNow;

                if (info.FailureCount >= _maxFailures)
                {
                    info.LockedUntil = DateTime.UtcNow.Add(_lockoutDuration);
                }
            }
        }

        public void Reset(string key)
        {
            _attempts.TryRemove(key, out _);
        }

        private class AttemptInfo
        {
            public int FailureCount { get; set; }
            public DateTime? LastFailure { get; set; }
            public DateTime? LockedUntil { get; set; }
        }
    }
}
