//! PCM-Werkzeuge (Ersatz fuer audioop, wie in voice_bridge.py nachgebaut):
//! rms (16 bit), tomono, lin2lin, ratecv mit Zustand ueber Bloecke hinweg.
use std::io::Write;

pub fn pcm_rms(fr: &[u8]) -> i64 {
    let n = fr.len() / 2;
    if n == 0 {
        return 0;
    }
    let mut s: f64 = 0.0;
    for (i, b) in fr.chunks_exact(2).enumerate() {
        let v = i16::from_le_bytes([b[0], b[1]]) as i64;
        s += (v * v) as f64;
        let _ = i;
    }
    (s / n as f64).sqrt() as i64
}

fn read_width(pcm: &[u8], width: usize) -> Vec<i64> {
    match width {
        2 => pcm.chunks_exact(2).map(|b| i16::from_le_bytes([b[0], b[1]]) as i64).collect(),
        4 => pcm.chunks_exact(4).map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64).collect(),
        1 => pcm.iter().map(|b| (*b as i64) - 128).collect(),
        3 => pcm.chunks_exact(3).map(|b| {
            let v = (b[0] as i64) | ((b[1] as i64) << 8) | ((b[2] as i64) << 16);
            v - ((v & 0x800000) << 1)
        }).collect(),
        _ => Vec::new(),
    }
}

fn write_width(vals: Vec<i64>, width: usize) -> Vec<u8> {
    match width {
        2 => vals.iter().flat_map(|v| (*v as i16).to_le_bytes()).collect(),
        4 => vals.iter().flat_map(|v| (*v as i32).to_le_bytes()).collect(),
        1 => vals.iter().map(|v| (*v as i64 as u8).wrapping_add(128)).collect(),
        3 => vals.iter().flat_map(|v| {
            let u = *v as u64 & 0xFFFFFF;
            [(u & 0xFF) as u8, ((u >> 8) & 0xFF) as u8, ((u >> 16) & 0xFF) as u8]
        }).collect(),
        _ => Vec::new(),
    }
}

/// wie audioop.tomono: l*lfactor + r*rfactor in double, begrenzt, abgerundet (floor).
pub fn pcm_tomono(pcm: &[u8], width: usize, lf: f64, rf: f64) -> Vec<u8> {
    let x = read_width(pcm, width);
    let lo = -(1i64 << (8 * width - 1));
    let hi = (1i64 << (8 * width - 1)) - 1;
    let mut out: Vec<i64> = Vec::with_capacity(x.len() / 2);
    let mut k = 0;
    while k + 1 < x.len() {
        let v = x[k] as f64 * lf + x[k + 1] as f64 * rf;
        out.push(if v > hi as f64 { hi } else if v < lo as f64 + 1.0 { lo } else { v.floor() as i64 });
        k += 2;
    }
    write_width(out, width)
}

/// wie audioop.lin2lin (im Port aktuell ungenutzt — Vervollstaendigung fuer andere Quellformate): ueber 32 bit (<<) und zurueck (arithmetisches >>).
#[allow(dead_code)]
pub fn pcm_lin2lin(pcm: &[u8], width: usize, newwidth: usize) -> Vec<u8> {
    let up = 8 * (4 - width);
    let down = 8 * (4 - newwidth);
    let vals: Vec<i64> = read_width(pcm, width).iter().map(|v| (v << up) >> down).collect();
    write_width(vals, newwidth)
}

/// Zustand von ratecv: (d, ((prev, cur), ...)) mit 32-bit-skalierten Samples.
pub struct RatecvState {
    pub d: i64,
    pub prev: Vec<i64>,
    pub cur: Vec<i64>,
}

/// wie audioop.ratecv (weightA=1, weightB=0); None = Anfang. Aufeinanderfolgende
/// Stuecke mit weitergereichtem Zustand ergeben dasselbe wie ein einziger Aufruf.
pub fn pcm_ratecv(pcm: &[u8], width: usize, nch: usize, inrate: i64, outrate: i64, state: Option<RatecvState>) -> (Vec<u8>, RatecvState) {
    assert!(nch >= 1 && inrate > 0 && outrate > 0);
    let g = gcd(inrate, outrate);
    let inrate = inrate / g;
    let outrate = outrate / g;
    let shift = 8 * (4 - width) as i64;
    let (mut d, mut prev, mut cur) = match state {
        None => (-outrate, vec![0; nch], vec![0; nch]),
        Some(s) => (s.d, s.prev, s.cur),
    };
    let x: Vec<i64> = read_width(pcm, width).iter().map(|v| v << shift).collect();
    let mut out: Vec<i64> = Vec::new();
    let mut i = 0usize;
    let mut n = x.len() / nch;
    loop {
        while d < 0 {
            if n == 0 {
                return (write_width(out, width), RatecvState { d, prev, cur });
            }
            for c in 0..nch {
                prev[c] = cur[c];
                cur[c] = x[i];
                i += 1;
            }
            n -= 1;
            d += outrate;
        }
        while d >= 0 {
            for c in 0..nch {
                let v = (prev[c] as f64 * d as f64 + cur[c] as f64 * (outrate - d) as f64) / outrate as f64;
                out.push((v as i64) >> shift);
            }
            d -= inrate;
        }
    }
}

fn gcd(a: i64, b: i64) -> i64 {
    if b == 0 { a } else { gcd(b, a % b) }
}

pub const RATE: usize = 8000;

/// WAV (beliebig) -> PCM 16 bit 8 kHz mono.
pub fn wav_to_pcm8k(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut reader = hound::WavReader::new(std::io::Cursor::new(data.to_vec())).map_err(|e| e.to_string())?;
    let spec = reader.spec();
    let samples: Vec<i64> = match spec.sample_format {
        hound::SampleFormat::Float => reader.samples::<f32>().map(|s| (s.unwrap_or(0.0) * 32768.0) as i64).collect(),
        hound::SampleFormat::Int => reader.samples::<i32>().map(|s| s.unwrap_or(0) as i64).collect(),
    };
    // auf 16 bit runter
    let shift = spec.bits_per_sample.saturating_sub(16).max(0);
    let mut pcm16: Vec<u8> = samples.iter().flat_map(|v| ((v >> shift) as i16).to_le_bytes()).collect();
    if spec.channels == 2 {
        pcm16 = pcm_tomono(&pcm16, 2, 0.5, 0.5);
    }
    if spec.sample_rate as usize != RATE {
        let (up, _) = pcm_ratecv(&pcm16, 2, 1, spec.sample_rate as i64, RATE as i64, None);
        pcm16 = up;
    }
    Ok(pcm16)
}

/// WAV 16 kHz mono erzeugen (fuer STT).
pub fn pcm8k_to_wav16k(pcm: &[u8]) -> Vec<u8> {
    let (up, _) = pcm_ratecv(pcm, 2, 1, RATE as i64, 16000, None);
    let mut buf: std::io::Cursor<Vec<u8>> = std::io::Cursor::new(Vec::new());
    {
        let mut w = hound::WavWriter::new(&mut buf, hound::WavSpec {
            channels: 1, sample_rate: 16000, bits_per_sample: 16, sample_format: hound::SampleFormat::Int,
        }).unwrap();
        for b in up.chunks_exact(2) {
            let _ = w.write_sample(i16::from_le_bytes([b[0], b[1]]));
        }
        let _ = w.finalize();
    }
    buf.into_inner()
}

/// MP3/Opus/FLAC -> PCM 16 bit 8 kHz mono (ueber ffmpeg).
pub fn mp3_to_pcm8k(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::process::{Command, Stdio};
    let mut child = Command::new("ffmpeg")
        .args(["-hide_banner", "-loglevel", "error", "-i", "pipe:0",
               "-f", "s16le", "-acodec", "pcm_s16le", "-ac", "1", "-ar", "8000", "pipe:1"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().map_err(|e| e.to_string())?;
    child.stdin.take().unwrap().write_all(data).map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() || out.stdout.is_empty() {
        return Err(format!("ffmpeg: {}", String::from_utf8_lossy(&out.stderr).chars().take(120).collect::<String>()));
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rms() {
        let fr: Vec<u8> = [100i16, -100, 100, -100].iter().flat_map(|v| v.to_le_bytes()).collect();
        assert_eq!(pcm_rms(&fr), 100);
        assert_eq!(pcm_rms(&[]), 0);
    }

    #[test]
    fn mono_und_rate() {
        let stereo: Vec<u8> = [100i16, 200, 300, 400].iter().flat_map(|v| v.to_le_bytes()).collect();
        let mono = pcm_tomono(&stereo, 2, 0.5, 0.5);
        assert_eq!(mono, [150i16, 350].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>());
        // 2 Samples 8 kHz -> 4 Samples 16 kHz, Zustandsfreiheit egal: Laenge pruefen
        let src: Vec<u8> = [0i16, 1000, 2000, 3000].iter().flat_map(|v| v.to_le_bytes()).collect();
        let (up, st) = pcm_ratecv(&src, 2, 1, 8000, 16000, None);
        let (up2, _) = pcm_ratecv(&[], 2, 1, 8000, 16000, Some(st));
        assert_eq!(up.len() / 2, 7); // wie audioop: 4 Eingaben -> 7 Ausgaben
        assert!(up2.is_empty());
    }

    #[test]
    fn lin2lin() {
        let src: Vec<u8> = [0x0100i16].iter().flat_map(|v| v.to_le_bytes()).collect();
        let b = pcm_lin2lin(&src, 2, 1);
        assert_eq!(b.len(), 1);
    }
}
