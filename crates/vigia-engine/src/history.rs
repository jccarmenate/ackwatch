//! Bajada y subida por segundo, durante los últimos cinco minutos.

use std::collections::VecDeque;

const SAMPLES: usize = 300;
const SPARK: usize = 30;

#[derive(Default)]
pub struct History {
    samples: VecDeque<(u32, u32)>,
    pending: (u64, u64),
}

impl History {
    pub fn add(&mut self, received: bool, bytes: u32) {
        let side = if received {
            &mut self.pending.0
        } else {
            &mut self.pending.1
        };
        *side += u64::from(bytes);
    }

    /// Cierra `seconds` segundos: lo pendiente cuenta en el último y los demás quedan a cero.
    pub fn close(&mut self, seconds: u64) {
        let gap = usize::try_from(seconds).unwrap_or(SAMPLES).min(SAMPLES) - 1;
        let (down, up) = std::mem::take(&mut self.pending);
        let clamp = |bytes: u64| u32::try_from(bytes).unwrap_or(u32::MAX);
        self.samples.extend(std::iter::repeat_n((0, 0), gap));
        self.samples.push_back((clamp(down), clamp(up)));
        let extra = self.samples.len().saturating_sub(SAMPLES);
        self.samples.drain(..extra);
    }

    /// Media de los dos últimos segundos: ETW entrega a golpes de hasta uno.
    pub fn rates(&self) -> (u64, u64) {
        let last = self.samples.iter().rev().take(2);
        let count = last.len().max(1) as u64;
        let (down, up) = last.fold((0, 0), |(down, up), sample| {
            (down + u64::from(sample.0), up + u64::from(sample.1))
        });
        (down / count, up / count)
    }

    /// Las muestras que haya, la más antigua primero.
    pub fn series(&self) -> (Vec<u32>, Vec<u32>) {
        self.samples.iter().copied().unzip()
    }

    pub fn spark(&self) -> Vec<u32> {
        let skip = self.samples.len().saturating_sub(SPARK);
        let recent = self.samples.iter().skip(skip);
        recent.map(|(down, up)| down.saturating_add(*up)).collect()
    }
}
