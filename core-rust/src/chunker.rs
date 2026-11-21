//! FastCDC normalized chunking with the frozen gear table (splitmix64, seed
//! "SV_fastc").  Must reproduce the JavaScript boundaries byte for byte.

#[derive(Debug, Clone, Copy)]
pub struct ChunkerParams {
    pub min: usize,
    pub avg: usize,
    pub max: usize,
}

impl Default for ChunkerParams {
    fn default() -> Self {
        Self { min: 256 * 1024, avg: 1024 * 1024, max: 4 * 1024 * 1024 }
    }
}

const GEAR_SEED: u64 = 0x5356_5f66_6173_7463;

pub fn gear_table() -> [u32; 256] {
    let mut state = GEAR_SEED;
    let mut table = [0u32; 256];
    for slot in table.iter_mut() {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        *slot = (z & 0xffff_ffff) as u32;
    }
    table
}

fn masks(params: &ChunkerParams) -> Result<(u32, u32), String> {
    let avg_bits = (params.avg as f64).log2().round() as u32;
    if !(10..=28).contains(&avg_bits) {
        return Err("chunker average size outside supported range".to_string());
    }
    let small = (1u32 << (avg_bits + 2).min(30)) - 1;
    let large = (1u32 << (avg_bits.saturating_sub(2)).max(8)) - 1;
    Ok((small, large))
}

fn find_boundary(bytes: &[u8], start: usize, available: usize, params: &ChunkerParams, gear: &[u32; 256]) -> usize {
    let (mask_small, mask_large) = masks(params).expect("validated chunker parameters");
    if available < params.min {
        return 0;
    }
    let limit = params.max.min(available);
    let mut hash: u32 = 0;
    for index in params.min..limit {
        hash = (hash >> 1).wrapping_add(gear[bytes[start + index] as usize]);
        let mask = if index < params.avg { mask_small } else { mask_large };
        if hash & mask == 0 {
            let candidate = index + 1;
            let rest = available - candidate;
            if rest > 0 && rest < params.min {
                return 0;
            }
            return candidate;
        }
    }
    if available >= params.max {
        params.max
    } else {
        0
    }
}

pub fn split<'a>(bytes: &'a [u8], params: &ChunkerParams) -> Vec<&'a [u8]> {
    let gear = gear_table();
    let mut chunks = Vec::new();
    let mut position = 0usize;
    while position < bytes.len() {
        let available = bytes.len() - position;
        let cut = if available < params.min { available } else { find_boundary(bytes, position, available, params, &gear) };
        let cut = if cut == 0 { available } else { cut };
        chunks.push(&bytes[position..position + cut]);
        position += cut;
    }
    chunks
}
