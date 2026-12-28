//! The packets in the list, spread over time: how much came and went at each moment, and what was
//! lost. Choosing a moment takes the list there.

use controller_protocol::{Command, Event, Moment, Query};
use eframe::egui::{Align, Align2, Layout, Rect, Role, Sense, Ui, WidgetInfo, pos2, vec2};

use crate::{
    chart::{SCALE, bar, ceiling, key, point, ring, scale},
    format::{number, rate},
    look::palette,
    poll::Poll,
    table::{Ask, Table, font},
    texts::Lang,
};

pub const HEIGHT: f32 = 142.0;
const EVERY: f64 = 1.0;
/// With less, the stretch it is about goes on its own line.
const ONE_ROW: f32 = 780.0;
/// What was lost goes below, on its own scale.
const LOSSES: f32 = 18.0;

pub struct Timeline {
    known: Poll<Query, Known>,
    /// The bar pointed at.
    at: Option<usize>,
}

#[derive(Default)]
struct Known {
    start_us: u64,
    step_us: u64,
    moments: Vec<Moment>,
}

fn known(ask: Ask, query: &Query) -> Known {
    match ask(Command::Timeline(query.clone())).pop() {
        Some(Event::Timeline {
            start_us,
            step_us,
            moments,
        }) => Known {
            start_us,
            step_us: step_us.max(1),
            moments,
        },
        // What is wrong with the search is said by the list.
        _ => Known::default(),
    }
}

impl Known {
    fn starts(&self, moment: usize) -> u64 {
        let since = self.step_us.saturating_mul(moment as u64);
        self.start_us.saturating_add(since)
    }

    /// Per second, in so many moments.
    fn rate(&self, bytes: u64, moments: usize) -> u64 {
        let long = u128::from(self.step_us) * moments.max(1) as u128;
        (u128::from(bytes) * 1_000_000 / long.max(1)) as u64
    }

    /// Of the first packet from then on or, if there is none, of the last ones.
    fn row(&self, at_us: u64) -> Option<usize> {
        let some = |(_, moment): &(usize, &Moment)| moment.packets > 0;
        let mut moments = self.moments.iter().enumerate().filter(some);
        let later = moments.clone().find(|(n, _)| self.starts(n + 1) > at_us);
        Some(later.or(moments.next_back())?.1.row as usize)
    }
}

impl Timeline {
    pub fn new() -> Self {
        Self {
            known: Poll::new(EVERY),
            at: None,
        }
    }

    pub fn show(&mut self, ui: &mut Ui, ask: Ask, table: &mut Table, filter: &str, lang: Lang) {
        let (t, colors) = (lang.t(), palette(ui));
        let query = table.query(filter, 0, 0, lang);
        let now = ui.input(|input| input.time);
        self.known
            .refresh(query.clone(), now, |query| Some(known(&mut *ask, query)));
        let none = Known::default();
        let known = self.known.value().unwrap_or(&none);
        let count = known.moments.len();
        self.at = self.at.filter(|at| *at < count);

        // What is pointed at or, with nothing pointed at, all of it.
        let shown = self.at.map_or(0..count, |at| at..at + 1);
        let sum = |of: fn(&Moment) -> u64| known.moments[shown.clone()].iter().map(of).sum::<u64>();
        let speed = |bytes| rate((count > 0).then(|| known.rate(bytes, shown.len())), lang);
        let unknown = |moment: &Moment| {
            let known = moment.down_bytes + moment.up_bytes;
            moment.bytes.saturating_sub(known)
        };
        let stretch = match self.at {
            Some(_) => t.timeline_at,
            None if count > 0 => t.timeline_all,
            None => "",
        };
        let stretch = stretch
            .replace("{from}", &seconds(known, known.starts(shown.start), lang))
            .replace("{to}", &seconds(known, known.starts(shown.end), lang));
        let apart = ui.available_width() < ONE_ROW;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            key(ui, colors.down, t.down_rate, &speed(sum(|m| m.down_bytes)));
            key(ui, colors.up, t.up_rate, &speed(sum(|m| m.up_bytes)));
            if known.moments.iter().any(|moment| unknown(moment) > 0) {
                key(ui, colors.quiet, t.timeline_unknown, &speed(sum(unknown)));
            }
            let losses = sum(|m| m.losses.into()).to_string();
            key(ui, colors.warn, t.losses, &losses);
            if !apart {
                let end = Layout::right_to_left(Align::Center);
                ui.with_layout(end, |ui| ui.colored_label(colors.quiet, &stretch));
            }
        });
        if apart {
            ui.colored_label(colors.quiet, &stretch);
        }

        let size = vec2(
            ui.available_width(),
            (ui.available_height() - 16.0).max(60.0),
        );
        let (mut rect, plot) = ui.allocate_exact_size(size, Sense::click());
        rect.min.x += SCALE;
        let fastest = |moment: &Moment| known.rate(moment.bytes, 1);
        let peak = known.moments.iter().map(fastest).max().unwrap_or(0);
        plot.widget_info(|| {
            let peak = rate(Some(peak), lang);
            WidgetInfo::labeled(Role::Image, true, t.timeline_chart.replace("{max}", &peak))
        });
        let chosen = point(ui, &plot, rect, count, &mut self.at);

        let painter = ui.painter();
        painter.rect_filled(rect, 0.0, colors.base);
        let (above, below) = rect.split_top_bottom_at_y(rect.bottom() - LOSSES);
        let top = ceiling(peak);
        scale(ui, above, top, |value| rate(Some(value), lang));
        let losses = known.moments.iter().map(|moment| moment.losses).max();
        let losses = losses.unwrap_or(0);
        let at = pos2(rect.left() - 6.0, below.center().y);
        let most = losses.to_string();
        painter.text(at, Align2::RIGHT_CENTER, most, font(11.0), colors.quiet);
        let step = rect.width() / count.max(1) as f32;
        for (n, moment) in known.moments.iter().enumerate() {
            let left = rect.left() + n as f32 * step;
            let column = |rect: Rect| rect.with_min_x(left).with_max_x(left + step);
            if self.at == Some(n) {
                painter.rect_filled(column(rect), 0.0, colors.pick);
            }
            let parts = [
                (moment.down_bytes, colors.down),
                (moment.up_bytes, colors.up),
                (unknown(moment), colors.quiet),
            ];
            let parts = parts.map(|(bytes, color)| (known.rate(bytes, 1), color));
            bar(painter, column(above), top, parts);
            let lost = [(moment.losses.into(), colors.warn)];
            bar(painter, column(below), losses.max(1).into(), lost);
            if n % count.div_ceil(8) == 0 {
                let at = pos2(left + 1.0, rect.bottom() + 2.0);
                let text = format!("{} s", seconds(known, known.starts(n), lang));
                painter.text(at, Align2::LEFT_TOP, text, font(11.0), colors.quiet);
            }
        }
        ring(ui, &plot, rect);

        if chosen && let Some(at) = self.at {
            // While it captures, the rows of a moment ago are others by now.
            let since = known.starts(at);
            if let Some(row) = self::known(ask, &query).row(since) {
                table.jump(row);
            }
        }
    }
}

/// With no more figures than each moment needs.
fn seconds(known: &Known, at_us: u64, lang: Lang) -> String {
    let digits = match known.step_us {
        0..10_000 => 3,
        10_000..100_000 => 2,
        100_000..1_000_000 => 1,
        _ => 0,
    };
    number(at_us as f64 / 1e6, digits, lang)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_moment_with_nothing_leads_to_the_next_packet() {
        let moment = |row, packets| Moment {
            row,
            packets,
            ..Moment::default()
        };
        let known = Known {
            start_us: 1_000,
            step_us: 100,
            moments: vec![moment(0, 2), moment(0, 0), moment(2, 5), moment(0, 0)],
        };
        for (at_us, row) in [
            (0, 0),
            (1_099, 0),
            (1_100, 2),
            (1_250, 2),
            (1_300, 2),
            (9_999, 2),
        ] {
            assert_eq!(known.row(at_us), Some(row), "{at_us}");
        }
        assert_eq!(Known::default().row(0), None);
        assert_eq!(known.rate(50, 1), 500_000);
        assert_eq!(known.rate(50, 4), 125_000);
    }
}
