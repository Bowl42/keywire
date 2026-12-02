use super::{DB, DE, Error, LB, LE, MAX_BLOCK, ORDER, Result, SLACK, WINDOW};

const TOKENS: usize = 8192;

/// A stream direction's deterministic keywire deflate encoder.
#[derive(Debug)]
pub struct Encoder {
    win: Box<[u8; 2 * WINDOW]>,
    head: Box<[u16; 8192]>,
    prev: Box<[u16; WINDOW]>,
    end: usize,
}

impl Default for Encoder {
    fn default() -> Self {
        Self {
            win: Box::new([0; 2 * WINDOW]),
            head: Box::new([0; 8192]),
            prev: Box::new([0; WINDOW]),
            end: 0,
        }
    }
}

impl Encoder {
    /// Creates an encoder with no history.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the history with the last 32 KiB of `dictionary`.
    pub fn reset(&mut self, dictionary: &[u8]) {
        self.head.fill(0);
        self.prev.fill(0);
        let dict = &dictionary[dictionary.len().saturating_sub(WINDOW)..];
        self.end = dict.len();
        self.win[..self.end].copy_from_slice(dict);
        for p in 0..self.end.saturating_sub(3) {
            self.insert(p);
        }
    }

    fn insert(&mut self, p: usize) -> usize {
        let v = u32::from_le_bytes([
            self.win[p],
            self.win[p + 1],
            self.win[p + 2],
            self.win[p + 3],
        ]);
        let h = (v.wrapping_mul(2_654_435_761) >> 19) as usize;
        let old = self.head[h];
        self.prev[p & (WINDOW - 1)] = old;
        self.head[h] = p as u16;
        usize::from(old)
    }
    fn slide(&mut self) {
        if self.end <= WINDOW {
            return;
        }
        let n = self.end - WINDOW;
        self.win.copy_within(n..self.end, 0);
        self.end = WINDOW;
        for v in self.head.iter_mut().chain(self.prev.iter_mut()) {
            *v = usize::from(*v).saturating_sub(n) as u16;
        }
    }
    fn search(
        &self,
        p: usize,
        mut cand: usize,
        mut best: usize,
        mut chain: usize,
        nice: usize,
    ) -> (usize, usize) {
        let limit = p.saturating_sub(WINDOW - 1).max(1);
        let max_len = 258.min(self.end - p);
        let nice = nice.min(max_len);
        let mut dist = 0;
        while cand >= limit && chain > 0 {
            if best < max_len
                && self.win[cand + best] == self.win[p + best]
                && self.win[cand] == self.win[p]
                && self.win[cand + 1] == self.win[p + 1]
            {
                let mut l = 2;
                while l < max_len && self.win[cand + l] == self.win[p + l] {
                    l += 1;
                }
                if l > best {
                    best = l;
                    dist = p - cand;
                    if l >= nice {
                        break;
                    }
                }
            }
            let next = usize::from(self.prev[cand & (WINDOW - 1)]);
            if next >= cand {
                break;
            }
            cand = next;
            chain -= 1;
        }
        (best, dist)
    }
    pub(super) fn history(&self) -> &[u8] {
        &self.win[self.end.saturating_sub(WINDOW)..self.end]
    }
    /// Encodes one nonempty block, using the normal matching algorithm.
    pub fn encode_block(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.encode(data, false)
    }
    /// Encodes one nonempty block, using the fast matching algorithm.
    pub fn encode_block_fast(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.encode(data, true)
    }
    fn encode(&mut self, mut data: &[u8], fast: bool) -> Result<Vec<u8>> {
        if data.is_empty() || data.len() > MAX_BLOCK {
            return Err(Error::InvalidSize);
        }
        let size = data.len();
        let mut out = BitOut::new(size + SLACK + 6);
        let mut tokens = Tokens::new();
        while !data.is_empty() {
            let n = data.len().min(WINDOW);
            if self.end + n > self.win.len() {
                self.slide();
            }
            let start = self.end;
            self.win[start..start + n].copy_from_slice(&data[..n]);
            self.end += n;
            data = &data[n..];
            self.compress(start, fast, &mut tokens, &mut out);
        }
        out.bits(0, 3);
        out.align();
        if out.buf.is_empty() || out.buf.len() > size + SLACK {
            return Err(Error::Encoder);
        }
        let mut result = Vec::with_capacity(out.buf.len() + 6);
        put_varint(&mut result, size * 2);
        put_varint(&mut result, out.buf.len());
        result.extend_from_slice(&out.buf);
        Ok(result)
    }
    fn compress(&mut self, start: usize, fast: bool, tokens: &mut Tokens, out: &mut BitOut) {
        let end = self.end;
        let mut block_start = start;
        let mut p = start;
        let mut previous_len = 2;
        let mut previous_dist = 0;
        let mut pending = false;
        while p < end {
            let cand = if p + 4 <= end { self.insert(p) } else { 0 };
            let (mut len, dist) = if cand > 0 && p - cand < WINDOW && (fast || previous_len < 16) {
                let best = if fast { 2 } else { previous_len };
                let chain = if fast {
                    4
                } else if best >= 8 {
                    8
                } else {
                    32
                };
                self.search(p, cand, best, chain, if fast { 16 } else { 128 })
            } else {
                (2, 0)
            };
            if len == 3 && dist > 4096 {
                len = 2;
            }
            if fast {
                if len >= 3 {
                    tokens.matched(len, dist);
                    if len <= 8 {
                        for q in p + 1..p + len {
                            if q + 4 <= end {
                                self.insert(q);
                            }
                        }
                    }
                    p += len;
                } else {
                    tokens.literal(self.win[p]);
                    p += 1;
                }
            } else if previous_len >= 3 && len <= previous_len {
                tokens.matched(previous_len, previous_dist);
                let stop = p - 1 + previous_len;
                for q in p + 1..stop {
                    if q + 4 <= end {
                        self.insert(q);
                    }
                }
                p = stop;
                pending = false;
                previous_len = 2;
            } else {
                if pending {
                    tokens.literal(self.win[p - 1]);
                }
                pending = true;
                previous_len = len;
                previous_dist = dist;
                p += 1;
            }
            if tokens.values.len() >= TOKENS - 2 {
                let cut = if !fast && pending { p - 1 } else { p };
                tokens.flush(&self.win[block_start..cut], out);
                block_start = cut;
            }
        }
        if pending {
            tokens.literal(self.win[end - 1]);
        }
        tokens.flush(&self.win[block_start..end], out);
    }
}

/// Encodes a nonempty block without compression or changing any history.
pub fn encode_plain(data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() || data.len() > MAX_BLOCK {
        return Err(Error::InvalidSize);
    }
    let mut result = Vec::with_capacity(data.len() + 3);
    put_varint(&mut result, data.len() * 2 + 1);
    result.extend_from_slice(data);
    Ok(result)
}
fn put_varint(out: &mut Vec<u8>, mut v: usize) {
    while v >= 128 {
        out.push((v as u8) | 128);
        v >>= 7;
    }
    out.push(v as u8);
}
fn length_code(length: usize) -> usize {
    if length == 258 {
        return 28;
    }
    (0..29)
        .find(|&i| length < LB[i] + (1 << LE[i]))
        .unwrap_or(28)
}
fn dist_code(d: usize) -> usize {
    if d < 4 {
        d
    } else {
        let n = (usize::BITS - 1 - d.leading_zeros()) as usize;
        2 * n + ((d >> (n - 1)) & 1)
    }
}
#[derive(Debug)]
struct Tokens {
    values: Vec<u32>,
    lit: [u16; 286],
    dist: [u16; 30],
}
impl Tokens {
    fn new() -> Self {
        Self {
            values: Vec::with_capacity(TOKENS),
            lit: [0; 286],
            dist: [0; 30],
        }
    }
    fn literal(&mut self, b: u8) {
        self.values.push(u32::from(b));
        self.lit[usize::from(b)] += 1;
    }
    fn matched(&mut self, l: usize, d: usize) {
        self.values
            .push((1 << 31) | (((l - 3) as u32) << 16) | (d - 1) as u32);
        self.lit[257 + length_code(l)] += 1;
        self.dist[dist_code(d - 1)] += 1;
    }
    fn flush(&mut self, raw: &[u8], out: &mut BitOut) {
        if self.values.is_empty() {
            return;
        }
        self.lit[256] = 1;
        let ll = lengths(&self.lit, 15);
        let dl = lengths(&self.dist, 15);
        let nl = (257..286)
            .rev()
            .find(|&i| ll[i] != 0)
            .map_or(257, |i| i + 1);
        let nd = (1..30).rev().find(|&i| dl[i] != 0).map_or(1, |i| i + 1);
        let (cls, cf) = code_lengths(&ll[..nl], &dl[..nd]);
        let cl = lengths(&cf, 7);
        let mut nc = 19;
        while nc > 4 && cl[ORDER[nc - 1]] == 0 {
            nc -= 1;
        }
        let extra: usize = (257..nl)
            .map(|i| usize::from(self.lit[i]) * LE[i - 257])
            .sum::<usize>()
            + (0..nd)
                .map(|i| usize::from(self.dist[i]) * DE[i])
                .sum::<usize>();
        let mut dyn_size = 14 + 3 * nc + extra;
        for &v in &cls {
            let s = usize::from(v & 31);
            dyn_size += usize::from(cl[s]);
            if s >= 16 {
                dyn_size += [2, 3, 7][s - 16];
            }
        }
        let mut fix = extra;
        for (i, &l) in ll.iter().enumerate().take(nl) {
            dyn_size += usize::from(self.lit[i]) * usize::from(l);
            fix += usize::from(self.lit[i]) * usize::from(fixed_lit(i));
        }
        for (i, &l) in dl.iter().enumerate().take(nd) {
            dyn_size += usize::from(self.dist[i]) * usize::from(l);
            fix += usize::from(self.dist[i]) * 5;
        }
        let stored = raw.len().div_ceil(65535) * 35 + 8 * raw.len() + 7;
        if stored <= dyn_size + 3 && stored <= fix + 3 {
            for chunk in raw.chunks(65535) {
                out.bits(0, 3);
                out.align();
                let n = chunk.len() as u16;
                out.buf.extend_from_slice(&n.to_le_bytes());
                out.buf.extend_from_slice(&(!n).to_le_bytes());
                out.buf.extend_from_slice(chunk);
            }
        } else if fix <= dyn_size {
            out.bits(2, 3);
            let lit: Vec<u8> = (0..288).map(fixed_lit).collect();
            let dist = [5u8; 32];
            let lc = canonical(&lit);
            let dc = canonical(&dist);
            self.write(out, &lit, &lc, &dist, &dc);
        } else {
            out.bits(4, 3);
            out.bits(nl - 257, 5);
            out.bits(nd - 1, 5);
            out.bits(nc - 4, 4);
            for &i in &ORDER[..nc] {
                out.bits(usize::from(cl[i]), 3);
            }
            let cc = canonical(&cl);
            for &v in &cls {
                let s = usize::from(v & 31);
                out.bits(cc[s], usize::from(cl[s]));
                if s >= 16 {
                    out.bits(usize::from(v >> 5), [2, 3, 7][s - 16]);
                }
            }
            let lc = canonical(&ll);
            let dc = canonical(&dl);
            self.write(out, &ll, &lc, &dl, &dc);
        }
        self.values.clear();
        self.lit.fill(0);
        self.dist.fill(0);
    }
    fn write(&self, out: &mut BitOut, ll: &[u8], lc: &[usize], dl: &[u8], dc: &[usize]) {
        for &t in &self.values {
            if t >> 31 == 0 {
                let i = t as usize;
                out.bits(lc[i], usize::from(ll[i]));
            } else {
                let len = ((t >> 16) & 255) as usize + 3;
                let d = (t & 0x7fff) as usize;
                let l = length_code(len);
                out.bits(lc[257 + l], usize::from(ll[257 + l]));
                out.bits(len - LB[l], LE[l]);
                let c = dist_code(d);
                out.bits(dc[c], usize::from(dl[c]));
                out.bits(d + 1 - DB[c], DE[c]);
            }
        }
        out.bits(lc[256], usize::from(ll[256]));
    }
}
fn fixed_lit(i: usize) -> u8 {
    if i < 144 {
        8
    } else if i < 256 {
        9
    } else if i < 280 {
        7
    } else {
        8
    }
}
fn code_lengths(ll: &[u8], dl: &[u8]) -> (Vec<u16>, [u16; 19]) {
    let mut lengths = Vec::with_capacity(316);
    lengths.extend_from_slice(ll);
    lengths.extend_from_slice(dl);
    let mut symbols = Vec::with_capacity(316);
    let mut freq = [0; 19];
    let mut add = |s: usize, e: usize| {
        symbols.push((s | (e << 5)) as u16);
        freq[s] += 1;
    };
    let mut i = 0;
    while i < lengths.len() {
        let v = lengths[i];
        let mut run = 1;
        while i + run < lengths.len() && lengths[i + run] == v {
            run += 1;
        }
        i += run;
        if v == 0 {
            while run >= 11 {
                let n = run.min(138);
                add(18, n - 11);
                run -= n;
            }
            if run >= 3 {
                add(17, run - 3);
                run = 0;
            }
        } else {
            add(usize::from(v), 0);
            run -= 1;
            while run >= 3 {
                let n = run.min(6);
                add(16, n - 3);
                run -= n;
            }
        }
        for _ in 0..run {
            add(usize::from(v), 0);
        }
    }
    (symbols, freq)
}
fn canonical(lengths: &[u8]) -> Vec<usize> {
    let mut count = [0usize; 16];
    for &l in lengths {
        count[usize::from(l)] += 1;
    }
    count[0] = 0;
    let mut next = [0; 16];
    let mut c = 0;
    for l in 1..16 {
        c = (c + count[l - 1]) << 1;
        next[l] = c;
    }
    let mut result = vec![0; lengths.len()];
    for (i, &l) in lengths.iter().enumerate() {
        if l != 0 {
            let n = usize::from(l);
            result[i] = next[n].reverse_bits() >> (usize::BITS as usize - n);
            next[n] += 1;
        }
    }
    result
}
fn lengths(freq: &[u16], max_bits: usize) -> Vec<u8> {
    let mut result = vec![0; freq.len()];
    let mut syms: Vec<usize> = (0..freq.len()).filter(|&i| freq[i] > 0).collect();
    if syms.is_empty() {
        return result;
    }
    if syms.len() == 1 {
        result[syms[0]] = 1;
        result[1usize.saturating_sub(syms[0])] = 1;
        return result;
    }
    syms.sort_unstable_by_key(|&i| (freq[i], i));
    let n = syms.len();
    let mut weight = [0usize; 572];
    let mut parent = [0usize; 572];
    for (i, &s) in syms.iter().enumerate() {
        weight[i] = usize::from(freq[s]);
    }
    let (mut leaf, mut inner, mut next) = (0, n, n);
    while next < 2 * n - 1 {
        let mut pick = || {
            if leaf < n && (inner >= next || weight[leaf] <= weight[inner]) {
                let p = leaf;
                leaf += 1;
                p
            } else {
                let p = inner;
                inner += 1;
                p
            }
        };
        let a = pick();
        let b = pick();
        weight[next] = weight[a] + weight[b];
        parent[a] = next;
        parent[b] = next;
        next += 1;
    }
    weight[2 * n - 2] = 0;
    for i in (0..2 * n - 2).rev() {
        weight[i] = weight[parent[i]] + 1;
    }
    for (i, &s) in syms.iter().enumerate() {
        result[s] = weight[i].min(max_bits) as u8;
    }
    let full = 1usize << max_bits;
    let mut kraft: usize = syms.iter().map(|&s| full >> result[s]).sum();
    while kraft > full {
        for &s in &syms {
            if usize::from(result[s]) < max_bits {
                kraft -= full >> (result[s] + 1);
                result[s] += 1;
                break;
            }
        }
    }
    while kraft < full {
        let longest = syms.iter().map(|&s| result[s]).max().unwrap_or(0);
        for &s in syms.iter().rev() {
            if result[s] == longest {
                kraft += full >> result[s];
                result[s] -= 1;
                break;
            }
        }
    }
    result
}
#[derive(Debug)]
struct BitOut {
    buf: Vec<u8>,
    acc: u64,
    count: usize,
}
impl BitOut {
    fn new(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            acc: 0,
            count: 0,
        }
    }
    fn bits(&mut self, v: usize, n: usize) {
        self.acc |= (v as u64) << self.count;
        self.count += n;
        while self.count >= 8 {
            self.buf.push(self.acc as u8);
            self.acc >>= 8;
            self.count -= 8;
        }
    }
    fn align(&mut self) {
        if self.count > 0 {
            self.buf.push(self.acc as u8);
            self.acc = 0;
            self.count = 0;
        }
    }
}
