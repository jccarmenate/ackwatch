//! Repeating a question to the engine without doing it on every frame.

/// Times are in seconds.
pub struct Poll<K, T> {
    every: f64,
    last: Option<(K, f64)>,
    value: Option<T>,
}

impl<K: PartialEq, T> Poll<K, T> {
    pub fn new(every: f64) -> Self {
        Self {
            every,
            last: None,
            value: None,
        }
    }

    /// Asks if the question has changed or the interval has passed. With no answer, the last one stands.
    pub fn refresh(&mut self, key: K, now: f64, ask: impl FnOnce(&K) -> Option<T>) {
        let fresh = |(last, at): &(K, f64)| *last == key && now - at < self.every;
        if self.last.as_ref().is_some_and(fresh) {
            return;
        }
        if let Some(value) = ask(&key) {
            self.value = Some(value);
        }
        self.last = Some((key, now));
    }

    /// The answer may have changed: it asks again the next time.
    pub fn again(&mut self) {
        self.last = None;
    }

    pub fn value(&self) -> Option<&T> {
        self.value.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_on_time_or_when_the_question_changes() {
        let mut poll = Poll::new(0.25);
        let mut asked = Vec::new();
        for (key, now) in [("a", 0.0), ("a", 0.2), ("a", 0.25), ("b", 0.3), ("b", 0.4)] {
            poll.refresh(key, now, |key| {
                asked.push((*key, now));
                Some(now)
            });
        }
        assert_eq!(asked, [("a", 0.0), ("a", 0.25), ("b", 0.3)]);
        assert_eq!(poll.value(), Some(&0.3));
    }

    #[test]
    fn keeps_the_last_answer_when_there_is_none() {
        let mut poll = Poll::new(0.25);
        poll.refresh((), 0.0, |()| Some(7));
        poll.refresh((), 1.0, |()| None);
        assert_eq!(poll.value(), Some(&7));
        let mut asked = false;
        poll.refresh((), 1.1, |()| {
            asked = true;
            None
        });
        assert!(!asked, "it also waits after a failure");
    }
}
