// Declarative change governance for MDN Apollo:
// Maintenance Windows (timezone-aware), Release Freezes, and Change Request Approval policies.

/**
 * Validates a maintenance window configuration.
 * Example: { daysOfWeek: [0, 6], startHour: 2, startMinute: 0, durationMinutes: 180, timezoneOffsetMinutes: 480, enforceForAll: false }
 */
export function validateMaintenanceWindow(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Maintenance window must be a JSON object');
  }
  if (!Array.isArray(raw.daysOfWeek) || raw.daysOfWeek.length === 0) {
    throw new Error('Maintenance window requires non-empty daysOfWeek array (0=Sun..6=Sat)');
  }
  const days = [...new Set(raw.daysOfWeek.map(Number))];
  if (days.some(d => !Number.isInteger(d) || d < 0 || d > 6)) {
    throw new Error('daysOfWeek values must be integers 0..6');
  }
  const startHour = Number(raw.startHour);
  const startMinute = Number(raw.startMinute ?? 0);
  const durationMinutes = Number(raw.durationMinutes);
  const timezoneOffsetMinutes = Number(raw.timezoneOffsetMinutes ?? 0);
  if (!Number.isInteger(startHour) || startHour < 0 || startHour > 23) {
    throw new Error('startHour must be an integer 0..23');
  }
  if (!Number.isInteger(startMinute) || startMinute < 0 || startMinute > 59) {
    throw new Error('startMinute must be an integer 0..59');
  }
  if (!Number.isInteger(durationMinutes) || durationMinutes <= 0 || durationMinutes > 1440) {
    throw new Error('durationMinutes must be an integer 1..1440');
  }
  if (!Number.isInteger(timezoneOffsetMinutes) || timezoneOffsetMinutes < -720 || timezoneOffsetMinutes > 840) {
    throw new Error('timezoneOffsetMinutes must be between -720 and 840');
  }
  return {
    daysOfWeek: days.sort((a, b) => a - b),
    startHour,
    startMinute,
    durationMinutes,
    timezoneOffsetMinutes,
    enforceForAll: Boolean(raw.enforceForAll),
  };
}

/**
 * Determines whether a given timestamp falls inside the configured maintenance window,
 * correctly handling timezone offsets and windows crossing midnight into the next day.
 */
export function isWithinMaintenanceWindow(windowConfig, nowInput = new Date()) {
  if (!windowConfig) return true;
  const nowMs = nowInput instanceof Date ? nowInput.getTime() : Date.parse(nowInput);
  if (Number.isNaN(nowMs)) throw new Error(`Invalid timestamp: ${nowInput}`);

  // Shift UTC timestamp by timezoneOffsetMinutes so UTC getters reflect local wall clock.
  const local = new Date(nowMs + (windowConfig.timezoneOffsetMinutes ?? 0) * 60_000);
  const localDay = local.getUTCDay();
  const localMinutes = local.getUTCHours() * 60 + local.getUTCMinutes();
  const startTotal = windowConfig.startHour * 60 + (windowConfig.startMinute ?? 0);
  const endTotal = startTotal + windowConfig.durationMinutes;

  const days = new Set(windowConfig.daysOfWeek);

  // Check window starting today
  if (days.has(localDay) && localMinutes >= startTotal && localMinutes < Math.min(endTotal, 1440)) {
    return true;
  }
  // Check window that started yesterday and wrapped past midnight
  if (endTotal > 1440) {
    const prevDay = (localDay + 6) % 7;
    const wrappedEnd = endTotal - 1440;
    if (days.has(prevDay) && localMinutes < wrappedEnd) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether a freeze record is active at `nowInput` and matches the given installation/customer.
 */
export function isFreezeActiveFor(freeze, { installationId, customer }, nowInput = new Date()) {
  if (!freeze || !freeze.active) return false;
  const nowMs = nowInput instanceof Date ? nowInput.getTime() : Date.parse(nowInput);
  if (freeze.startsAt && nowMs < Date.parse(freeze.startsAt)) return false;
  if (freeze.endsAt && nowMs >= Date.parse(freeze.endsAt)) return false;
  if (freeze.scope === 'global') return true;
  if (freeze.scope === `customer:${customer}`) return true;
  if (freeze.scope === `installation:${installationId}`) return true;
  return false;
}
