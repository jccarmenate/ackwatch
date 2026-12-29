//! A packet from the network: the first byte is the kind of adapter.
#![no_main]

use controller_dissect::{answer, dissect, site};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((link, data)) = data.split_first() else {
        return;
    };
    let mut packet = dissect((*link).into(), data);
    for layer in &packet.layers {
        assert!(data.get(layer.at.clone()).is_some(), "{layer:?}");
        for field in &layer.fields {
            assert!(data.get(field.at.clone()).is_some(), "{field:?}");
        }
    }
    packet.greeting.clone().tell(&mut packet);
    site(data);
    let (question, said) = data.split_at(data.len() / 2);
    answer(question, said);
    answer(data, data);
});
