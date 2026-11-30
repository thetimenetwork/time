// What kind of file some bytes are, read from the bytes themselves.
//
// A CID names bytes and says nothing of their kind, and the content service does not take anybody's word for it: it
// looks at how the file begins. Only the kinds below are ever served as themselves (a picture a page can show, a
// sound it can play, plain text, JSON). A web page or an SVG drawing is never served as one: a small one of one
// block reads as plain text, which a browser shows and never runs, and every other file is served as
// `application/octet-stream`, which a browser saves.
//
// It runs in a browser and in Node alike, so a page can tell beforehand how a file it sends will be served.

export const OCTET_STREAM = 'application/octet-stream';
/// The kinds a file is served as when it is recognised.
export const SHOWN = Object.freeze(['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/avif', 'audio/mpeg', 'audio/mp4', 'audio/ogg', 'audio/webm', 'audio/wav', 'audio/flac', 'video/mp4', 'application/json', 'text/plain; charset=utf-8']);
/// A file of text or JSON is recognised only when it is one block and no longer than this.
export const MAX_TEXT_BYTES = 262144;

const ascii = (bytes, at, text) => { if (bytes.length < at + text.length) return false; for (let i = 0; i < text.length; i++) if (bytes[at + i] !== text.charCodeAt(i)) return false; return true; };
const starts = (bytes, ...values) => bytes.length >= values.length && values.every((value, i) => bytes[i] === value);

/// The kind of a file from its first bytes (`head`, at least its first 64 when it has that many). `whole` is true
/// when `head` is the entire file: text and JSON are recognised only then.
export function mediaTypeOf(head, { whole = false } = {}) {
  if (!(head instanceof Uint8Array)) return OCTET_STREAM;
  if (starts(head, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return 'image/png';
  if (starts(head, 0xff, 0xd8, 0xff)) return 'image/jpeg';
  if (ascii(head, 0, 'GIF87a') || ascii(head, 0, 'GIF89a')) return 'image/gif';
  if (ascii(head, 0, 'RIFF') && ascii(head, 8, 'WEBP')) return 'image/webp';
  if (ascii(head, 0, 'RIFF') && ascii(head, 8, 'WAVE')) return 'audio/wav';
  if (ascii(head, 4, 'ftyp')) {
    if (ascii(head, 8, 'avif') || ascii(head, 8, 'avis')) return 'image/avif';
    if (ascii(head, 8, 'M4A ') || ascii(head, 8, 'M4B ')) return 'audio/mp4';
    if (['isom', 'iso2', 'iso5', 'iso6', 'mp41', 'mp42', 'avc1', 'dash', 'M4V ', 'mmp4'].some((brand) => ascii(head, 8, brand))) return 'video/mp4';
    return OCTET_STREAM;
  }
  if (ascii(head, 0, 'OggS')) return 'audio/ogg';
  if (starts(head, 0x1a, 0x45, 0xdf, 0xa3)) {
    // Matroska and WebM begin alike; the document type is spelled within the first bytes.
    for (let at = 4; at <= Math.min(head.length, 64) - 4; at++) if (ascii(head, at, 'webm')) return 'audio/webm';
    return OCTET_STREAM;
  }
  if (ascii(head, 0, 'fLaC')) return 'audio/flac';
  if (ascii(head, 0, 'ID3') || (head.length >= 2 && head[0] === 0xff && (head[1] & 0xe6) === 0xe2)) return 'audio/mpeg';
  if (whole && head.length > 0 && head.length <= MAX_TEXT_BYTES) {
    let text;
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(head); } catch { return OCTET_STREAM; }
    // Control characters other than tab, line feed and carriage return are not text.
    if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(text)) return OCTET_STREAM;
    const first = text.trimStart()[0];
    if (first === '{' || first === '[') { try { JSON.parse(text); return 'application/json'; } catch { /* not JSON: text */ } }
    return 'text/plain; charset=utf-8';
  }
  return OCTET_STREAM;
}
