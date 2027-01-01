//! Registration policy. Only the server task applies inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppEvent {
    /// The app returned to the foreground.
    Foreground,
    /// The app entered the background.
    Background,
    /// A network is available. Retire the old path even if it was still up.
    NetworkChanged,
    /// No network is available.
    NetworkLost,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Input {
    App(AppEvent),
    Hold(bool),
    Keep(bool),
}

pub(crate) struct LifeState {
    foreground: bool,
    network: bool,
    hold: bool,
    keep: bool,
}

pub(crate) struct Change {
    pub before: bool,
    pub register: bool,
    pub cause: &'static str,
    pub network_changed: bool,
}

impl LifeState {
    pub fn new(keep: bool) -> Self {
        Self {
            foreground: true,
            network: true,
            hold: false,
            keep,
        }
    }

    pub fn target(&self) -> bool {
        self.network && (self.foreground || self.keep || self.hold)
    }

    pub fn apply(&mut self, input: Input) -> Option<Change> {
        use AppEvent::*;
        let before = self.target();
        let (field, value, cause) = match input {
            Input::App(Foreground) => (&mut self.foreground, true, "app_foreground"),
            Input::App(Background) => (&mut self.foreground, false, "app_background"),
            Input::App(NetworkChanged) => (&mut self.network, true, "network_changed"),
            Input::App(NetworkLost) => (&mut self.network, false, "network_lost"),
            Input::Hold(v) => (
                &mut self.hold,
                v,
                if v {
                    "background_hold"
                } else {
                    "background_hold_released"
                },
            ),
            Input::Keep(v) => (&mut self.keep, v, "setting_changed"),
        };
        let network_changed = matches!(input, Input::App(NetworkChanged));
        if *field == value && !network_changed {
            return None;
        }
        *field = value;
        Some(Change {
            before,
            register: self.target(),
            cause,
            network_changed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{AppEvent::*, Input::*, LifeState};
    #[test]
    fn only_network_changes_repeat() {
        let mut life = LifeState::new(false);
        assert!(life.apply(App(Foreground)).is_none());
        assert!(life.apply(App(Background)).unwrap().before);
        assert!(life.apply(App(Background)).is_none());
        assert!(life.apply(App(NetworkLost)).is_some());
        for _ in 0..2 {
            let change = life.apply(App(NetworkChanged)).unwrap();
            assert!(change.network_changed && !change.register);
        }
        assert!(life.apply(Hold(true)).unwrap().register);
        assert!(life.apply(Hold(true)).is_none());
        assert!(!life.apply(Hold(false)).unwrap().register);
        assert!(life.apply(Keep(true)).unwrap().register);
    }

    #[test]
    fn registration_requires_a_network_and_a_reason_to_stay_up() {
        for foreground in [false, true] {
            for network in [false, true] {
                for keep in [false, true] {
                    for hold in [false, true] {
                        let life = LifeState {
                            foreground,
                            network,
                            keep,
                            hold,
                        };
                        assert_eq!(
                            life.target(),
                            if !network {
                                false
                            } else if foreground {
                                true
                            } else {
                                keep || hold
                            }
                        );
                    }
                }
            }
        }
    }
}
