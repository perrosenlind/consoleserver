import { describe, expect, it } from 'vitest';
import {
  fileSafe,
  formatBytes,
  formatDateTime,
  isZeroTime,
  formatDuration,
  formatFrameTs,
  formatSerial,
  parseGoDuration,
  relativeTime,
  resolveTimeZone,
  shortId,
  timeZoneOptions,
  usbId,
} from './format';
import { b64ToBytes, bytesToB64, textToB64, textToBytes } from './base64';

const NS = Date.UTC(2026, 0, 2, 3, 4, 5, 678) * 1e6;

describe('time formatting', () => {
  it('formats frame timestamps in a timezone with/without ms', () => {
    expect(formatFrameTs(NS, 'UTC')).toBe('03:04:05.678');
    expect(formatFrameTs(NS, 'UTC', false)).toBe('03:04:05');
    expect(formatFrameTs(NS, 'Europe/Stockholm')).toBe('04:04:05.678');
    expect(formatFrameTs(NS, 'Asia/Kolkata', false)).toBe('08:34:05');
  });

  it('formats datetimes and handles empty/invalid', () => {
    expect(formatDateTime('2026-01-02T03:04:05.678Z', 'UTC')).toBe('2026-01-02 03:04:05');
    expect(formatDateTime('0001-01-01T00:00:00Z', 'UTC')).toBe('—');
    expect(relativeTime('0001-01-01T00:00:00Z')).toBe('—');
    expect([undefined, '', 'x', '0001-01-01T00:00:00Z', '2026-01-02T03:04:05Z'].map(isZeroTime)).toEqual([true, true, true, true, false]);
    expect(formatDateTime(new Date('2026-01-02T03:04:05.678Z'), 'UTC', true)).toBe('2026-01-02 03:04:05.678');
    expect(formatDateTime(undefined)).toBe('—');
    expect(formatDateTime('nope')).toBe('—');
  });

  it('resolves timezones', () => {
    expect(resolveTimeZone('browser')).toBeUndefined();
    expect(resolveTimeZone(undefined)).toBeUndefined();
    expect(resolveTimeZone('Not/AZone')).toBeUndefined();
    expect(resolveTimeZone('UTC')).toBe('UTC');
    expect(formatFrameTs(NS, 'Not/AZone')).toMatch(/^\d\d:\d\d:\d\d\.678$/);
  });

  it('relative times', () => {
    const now = Date.UTC(2026, 0, 2);
    const ago = (s: number) => new Date(now - s * 1000).toISOString();
    expect(relativeTime(ago(2), now)).toBe('just now');
    expect(relativeTime(ago(30), now)).toBe('30s ago');
    expect(relativeTime(ago(120), now)).toBe('2m ago');
    expect(relativeTime(ago(7200), now)).toBe('2h ago');
    expect(relativeTime(ago(3 * 86400), now)).toBe('3d ago');
    expect(relativeTime(ago(-90), now)).toBe('in 1m');
    expect(relativeTime(null)).toBe('—');
    expect(relativeTime('bad')).toBe('—');
    expect(relativeTime(new Date(now - 10_000), now)).toBe('10s ago');
  });

  it('timezone options start with browser and UTC', () => {
    const o = timeZoneOptions();
    expect(o.slice(0, 2)).toEqual(['browser', 'UTC']);
    expect(o.filter((z) => z === 'UTC')).toHaveLength(1);
  });
});

describe('durations', () => {
  it('parses Go durations', () => {
    expect(parseGoDuration('30s')).toBe(30_000);
    expect(parseGoDuration('250ms')).toBe(250);
    expect(parseGoDuration('1h2m3.5s')).toBe(3_723_500);
    expect(parseGoDuration('1500us')).toBe(1.5);
    expect(parseGoDuration('2000000ns')).toBe(2);
    expect(parseGoDuration('-1s')).toBe(-1000);
    expect(parseGoDuration('0')).toBe(0);
    expect(parseGoDuration('')).toBeNaN();
    expect(parseGoDuration('5 minutes')).toBeNaN();
  });

  it('formats durations', () => {
    expect(formatDuration(250)).toBe('250ms');
    expect(formatDuration(5_000)).toBe('5s');
    expect(formatDuration(65_000)).toBe('1m 5s');
    expect(formatDuration(3_723_500)).toBe('1h 2m');
    expect(formatDuration(3 * 86400e3 + 4 * 3600e3)).toBe('3d 4h');
    expect(formatDuration(NaN)).toBe('—');
  });
});

describe('misc formatting', () => {
  it('shortId', () => {
    expect(shortId('web-0123456789abcdef')).toBe('01234567');
    expect(shortId('abc')).toBe('abc');
    expect(shortId(undefined)).toBe('—');
  });

  it('formatSerial', () => {
    expect(formatSerial({ baud: 9600, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' })).toBe('9600 8N1');
    expect(formatSerial({ baud: 115200, data_bits: 7, parity: 'even', stop_bits: 2, flow: 'rtscts' })).toBe('115200 7E2 rtscts');
    expect(formatSerial({ baud: 1200, data_bits: 8, parity: '', stop_bits: 1, flow: '' })).toBe('1200 8N1');
  });

  it('formatBytes', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.5 KiB');
    expect(formatBytes(5 * 1024 ** 3)).toBe('5.0 GiB');
    expect(formatBytes(-1)).toBe('—');
  });

  it('usbId and fileSafe', () => {
    expect(usbId('0403', '6001')).toBe('0403:6001');
    expect(usbId('0403')).toBe('0403:????');
    expect(usbId()).toBe('');
    expect(fileSafe('FGT LAB/A:1')).toBe('FGT_LAB_A_1');
    expect(fileSafe('///')).toBe('session');
  });
});

describe('base64', () => {
  it('round-trips bytes and unicode text', () => {
    const big = new Uint8Array(70000).map((_, i) => i % 256);
    expect(b64ToBytes(bytesToB64(big))).toEqual(big);
    expect(new TextDecoder().decode(b64ToBytes(textToB64('héllo ✓')))).toBe('héllo ✓');
    expect(Array.from(textToBytes('é'))).toEqual([0xc3, 0xa9]);
  });
});
