// Declarative change governance for MDN Apollo:
// Maintenance Windows (IANA timezone & fixed-offset aware), Suppression Windows,
// Release Freezes, and Change Request Approval policies.

const WEEKDAY_TO_INT = Object.freeze({
  Sun: 0,
  Mon: 1,
  Tue: 2,
  Wed: 3,
  Thu: 4,
  Fri: 5,
  Sat: 6,
});

function validateIanaTimezone(rawTz) {
  if (rawTz === undefined || rawTz === null || rawTz === '') return null;
  if (typeof rawTz !== 'string' || !rawTz.trim() || rawTz.trim().length > 100) {
    throw new Error(`Invalid IANA timezone: ${String(rawTz)}`);
  }
  const tz = rawTz.trim();
  try {
    // Throws RangeError for unrecognized IANA zone identifiers.
    new Intl.DateTimeFormat('en-US', { timeZone: tz });
  } catch {
    throw new Error(`Invalid IANA timezone: ${tz}`);
  }
  return tz;
}

function resolveLocalWallClock(nowMs, { timezone = null, timezoneOffsetMinutes = 0 } = {}) {
  if (timezone) {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: timezone,
      weekday: 'short',
      hour: '2-digit',
      minute: '2-digit',
      hourCycle: 'h23',
    }).formatToParts(new Date(nowMs));
    let weekday = null;
    let hour = null;
    let minute = null;
    for (const p of parts) {
      if (p.type === 'weekday') weekday = WEEKDAY_TO_INT[p.value];
      else if (p.type === 'hour') hour = Number(p.value) % 24;
      else if (p.type === 'minute') minute = Number(p.value);
    }
    if (weekday === null || weekday === undefined || !Number.isInteger(hour) || !Number.isInteger(minute)) {
      throw new Error(`Unable to resolve local wall clock for timezone ${timezone}`);
    }
    return { localDay: weekday, localMinutes: hour * 60 + minute };
  }
  // Shift UTC timestamp by timezoneOffsetMinutes so UTC getters reflect local wall clock.
  const local = new Date(nowMs + (timezoneOffsetMinutes ?? 0) * 60_000);
  return {
    localDay: local.getUTCDay(),
    localMinutes: local.getUTCHours() * 60 + local.getUTCMinutes(),
  };
}

function matchesRecurringWindow(windowConfig, nowMs) {
  const { localDay, localMinutes } = resolveLocalWallClock(nowMs, windowConfig);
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

function validateRecurringSchedule(raw, label, defaultEnforceForAll) {
  if (!Array.isArray(raw.daysOfWeek) || raw.daysOfWeek.length === 0) {
    throw new Error(`${label} requires non-empty daysOfWeek array (0=Sun..6=Sat)`);
  }
  const days = [...new Set(raw.daysOfWeek.map(Number))];
  if (days.some(d => !Number.isInteger(d) || d < 0 || d > 6)) {
    throw new Error('daysOfWeek values must be integers 0..6');
  }
  const startHour = Number(raw.startHour);
  const startMinute = Number(raw.startMinute ?? 0);
  const durationMinutes = Number(raw.durationMinutes);
  const timezone = validateIanaTimezone(raw.timezone);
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
    ...(timezone ? { timezone } : {}),
    enforceForAll: raw.enforceForAll === undefined ? defaultEnforceForAll : Boolean(raw.enforceForAll),
  };
}

/**
 * Validates a maintenance window configuration.
 * Example: { daysOfWeek: [0, 6], startHour: 2, startMinute: 0, durationMinutes: 180, timezone: 'America/New_York', timezoneOffsetMinutes: 480, enforceForAll: false }
 */
export function validateMaintenanceWindow(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Maintenance window must be a JSON object');
  }
  return validateRecurringSchedule(raw, 'Maintenance window', false);
}

function parseNowMs(nowInput) {
  if (nowInput instanceof Date) return nowInput.getTime();
  if (typeof nowInput === 'number') return Number.isFinite(nowInput) ? nowInput : NaN;
  return Date.parse(nowInput);
}

/**
 * Determines whether a given timestamp falls inside the configured maintenance window,
 * correctly handling IANA timezones (including DST), fixed timezone offsets, and windows crossing midnight.
 */
export function isWithinMaintenanceWindow(windowConfig, nowInput = new Date()) {
  if (!windowConfig) return true;
  const nowMs = parseNowMs(nowInput);
  if (Number.isNaN(nowMs)) throw new Error(`Invalid timestamp: ${nowInput}`);
  return matchesRecurringWindow(windowConfig, nowMs);
}

/**
 * Validates a suppression (blackout) window configuration.
 * Supports either:
 * 1) Recurring weekly blackout: { daysOfWeek, startHour, startMinute?, durationMinutes, timezone?, timezoneOffsetMinutes?, enforceForAll?, reason?, id? }
 * 2) Absolute ISO blackout range: { startsAt, endsAt, enforceForAll?, reason?, id? }
 */
export function validateSuppressionWindow(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Suppression window must be a JSON object');
  }
  const meta = {};
  if (raw.id !== undefined && raw.id !== null && raw.id !== '') {
    if (typeof raw.id !== 'string' || !raw.id.trim() || raw.id.trim().length > 128) {
      throw new Error('Suppression window id must be a non-empty string (<=128 chars)');
    }
    meta.id = raw.id.trim();
  }
  if (raw.reason !== undefined && raw.reason !== null && raw.reason !== '') {
    if (typeof raw.reason !== 'string' || !raw.reason.trim() || raw.reason.trim().length > 256) {
      throw new Error('Suppression window reason must be a non-empty string (<=256 chars)');
    }
    meta.reason = raw.reason.trim();
  }

  const hasAbsolute = raw.startsAt !== undefined || raw.endsAt !== undefined;
  const hasRecurring = raw.daysOfWeek !== undefined;
  if (hasAbsolute && !hasRecurring) {
    if (typeof raw.startsAt !== 'string' || typeof raw.endsAt !== 'string') {
      throw new Error('Absolute suppression window requires valid ISO startsAt and endsAt strings');
    }
    const startMs = Date.parse(raw.startsAt);
    const endMs = Date.parse(raw.endsAt);
    if (Number.isNaN(startMs) || Number.isNaN(endMs)) {
      throw new Error('Suppression window startsAt and endsAt must be valid ISO-8601 timestamps');
    }
    if (endMs <= startMs) {
      throw new Error('Suppression window endsAt must be strictly after startsAt');
    }
    return {
      ...meta,
      startsAt: new Date(startMs).toISOString(),
      endsAt: new Date(endMs).toISOString(),
      enforceForAll: raw.enforceForAll === undefined ? true : Boolean(raw.enforceForAll),
    };
  }
  if (hasRecurring && !hasAbsolute) {
    return {
      ...meta,
      ...validateRecurringSchedule(raw, 'Suppression window', true),
    };
  }
  throw new Error('Suppression window must specify either recurring daysOfWeek schedule or absolute startsAt/endsAt range');
}

/**
 * Determines whether a given timestamp falls inside a suppression window (or array of suppression windows).
 */
export function isWithinSuppressionWindow(windowOrList, nowInput = new Date()) {
  if (!windowOrList) return false;
  const nowMs = parseNowMs(nowInput);
  if (Number.isNaN(nowMs)) throw new Error(`Invalid timestamp: ${nowInput}`);
  if (Array.isArray(windowOrList)) {
    return windowOrList.some(w => isWithinSuppressionWindow(w, nowMs));
  }
  if (windowOrList.startsAt && windowOrList.endsAt) {
    const startMs = Date.parse(windowOrList.startsAt);
    const endMs = Date.parse(windowOrList.endsAt);
    return !Number.isNaN(startMs) && !Number.isNaN(endMs) && nowMs >= startMs && nowMs < endMs;
  }
  if (Array.isArray(windowOrList.daysOfWeek)) {
    return matchesRecurringWindow(windowOrList, nowMs);
  }
  return false;
}

/**
 * Checks whether a freeze record is active at `nowInput` and matches the given installation/customer/product/channel.
 * Supported scopes: `global`, `customer:<id>`, `installation:<id>`, `product:<name>`, `channel:<name>`.
 */
export function isFreezeActiveFor(
  freeze,
  { installationId, customer, product = null, solution = null, channel = null },
  nowInput = new Date(),
) {
  if (!freeze || !freeze.active) return false;
  const nowMs = parseNowMs(nowInput);
  if (freeze.startsAt && nowMs < Date.parse(freeze.startsAt)) return false;
  if (freeze.endsAt && nowMs >= Date.parse(freeze.endsAt)) return false;
  if (freeze.scope === 'global') return true;
  if (customer && freeze.scope === `customer:${customer}`) return true;
  if (installationId && freeze.scope === `installation:${installationId}`) return true;
  const effectiveProduct = product ?? solution ?? null;
  if (effectiveProduct && freeze.scope === `product:${effectiveProduct}`) return true;
  if (channel && freeze.scope === `channel:${channel}`) return true;
  return false;
}
