use super::*;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

type Command = fn(&mut App);

pub(crate) struct Action {
    pub name: &'static str,
    pub shortcut: &'static str,
    run: Command,
}

#[derive(Default)]
pub(crate) struct Actions {
    pub query: String,
    pub selected: usize,
    items: Vec<Action>,
}

impl Actions {
    fn add(&mut self, name: &'static str, shortcut: &'static str, run: Command) {
        self.items.push(Action {
            name,
            shortcut,
            run,
        });
    }

    pub fn matches(&self) -> impl Iterator<Item = &Action> {
        let query = self.query.to_lowercase();
        self.items.iter().filter(move |a| {
            let name = a.name.to_lowercase();
            query.split_whitespace().all(|term| name.contains(term))
        })
    }

    fn inspector(&mut self, pane: PacketPane, investigating: bool) {
        match pane {
            PacketPane::Fields => {
                if investigating {
                    self.add(
                        "Correlate field across pinned packets",
                        "r",
                        App::correlate_field,
                    );
                }
                self.add("Search header fields", "/", App::start_header_search);
                self.add(
                    "Filter packets by selected field",
                    "f",
                    App::apply_selected_header_filter,
                );
                self.add("Copy field value", "y", |a| a.copy_inspection(false));
                self.add(
                    "Show field in bytes",
                    "Right",
                    App::jump_selected_header_to_bytes,
                );
            }
            PacketPane::Bytes => {
                self.add("Open byte lab", "b", App::open_byte_lab);
                self.add("Copy selected bytes", "y", |a| a.copy_inspection(false));
            }
            PacketPane::List => {}
        }
        self.add("Find packet", "Ctrl+F", |a| a.open_packet_find(false));
        self.add("Go to packet number", "Ctrl+G", |a| {
            a.open_packet_find(true)
        });
    }

    fn investigate(&mut self, view: InvestigationView) {
        use InvestigationView::*;
        if view == Transactions {
            self.add("Follow next evidence packet", "Enter", |a| {
                a.visit_transaction(false)
            });
            self.add("Pin exchange or handshake packets", "u", |a| {
                a.visit_transaction(true)
            });
            self.add("Next exchange in this packet", "Right", |a| {
                a.cycle_exchange(true)
            });
            self.add("Previous exchange in this packet", "Left", |a| {
                a.cycle_exchange(false)
            });
        } else if view == Flow {
            self.add("Follow next TCP payload packet", "Enter", |a| {
                a.visit_tcp_payload(false)
            });
            self.add("Pin TCP payload packets", "u", |a| {
                a.visit_tcp_payload(true)
            });
        }
        let pane = match view {
            Decode => PacketPane::Fields,
            Bytes => PacketPane::Bytes,
            _ => PacketPane::List,
        };
        self.inspector(pane, true);
        self.add("Inspect header fields", "", |a| a.inspect_view(Decode));
        self.add("Inspect hex and ASCII bytes", "", |a| a.inspect_view(Bytes));
        self.add("Transactions and TLS handshakes", "t", |a| {
            a.inspect_view(Transactions)
        });
        self.add("Conversation timeline and flow", "o", |a| {
            a.inspect_view(Flow)
        });
        self.add(
            "Follow reassembled stream",
            "s",
            App::open_active_investigation_stream_overlay,
        );
        self.add("Compare pinned packets", "=", App::open_packet_comparison);
        self.add("Show or hide investigation tray", "w", App::toggle_worklist);
        self.add("Add more packets from traffic", "a", |a| {
            a.packet_pane = PacketPane::List;
            a.navigate_to(Tab::Packets);
        });
        self.add("Packet summary", "", |a| a.inspect_view(Summary));
        self.add("Payload strings", "", |a| a.inspect_view(Strings));
        self.add("Encrypted traffic", "", |a| a.inspect_view(Encrypted));
        self.add("Packet security findings", "", |a| a.inspect_view(Security));
        self.add("Investigation notes", "", |a| a.inspect_view(Notes));
    }
}

impl App {
    pub(crate) fn open_packet_find(&mut self, jump: bool) {
        self.packet_find.open = true;
        self.packet_find.jump = jump;
        self.packet_find.input.clear();
    }

    fn inspect_view(&mut self, view: InvestigationView) {
        if view == InvestigationView::Bytes && self.investigation_view == InvestigationView::Decode
        {
            self.focus_field_bytes();
        }
        self.investigation_view = view;
        self.investigation_scroll = 0;
    }

    pub(crate) fn open_actions(&mut self) {
        let mut menu = Actions::default();
        match self.active_tab {
            Tab::Packets => {
                menu.add(
                    "Investigate selected packet",
                    "Enter",
                    Self::open_selected_packet_investigation,
                );
                menu.add(
                    "Pin packet to investigation",
                    "m",
                    Self::mark_selected_packet_for_investigation,
                );
                menu.add("Return to investigation", "v", |a| {
                    a.navigate_to(Tab::Investigate)
                });
                menu.add("Inspect header fields", "", |a| {
                    a.packet_pane = PacketPane::Fields
                });
                menu.add("Inspect hex and ASCII bytes", "", |a| {
                    if a.packet_pane == PacketPane::Fields {
                        a.focus_field_bytes();
                    }
                    a.packet_pane = PacketPane::Bytes;
                });
                menu.inspector(self.packet_pane, false);
                menu.add("Filter traffic", "", |a| {
                    a.clear_flow_packet_filter();
                    a.filter.active = true;
                });
                if !self.offline_review() {
                    menu.add(
                        if self.capturing {
                            "Pause capture"
                        } else {
                            "Resume capture"
                        },
                        "Space",
                        Self::toggle_capture,
                    );
                }
            }
            Tab::Investigate => menu.investigate(self.investigation_view),
            Tab::Flows => {
                menu.add("View packets in flow", "Enter", Self::flows_jump_to_packets);
                menu.add("Follow reassembled stream", "f", Self::flows_open_stream);
            }
            Tab::Security if self.security_tab == SecuritySubTab::Alerts => {
                menu.add("Investigate selected alert", "V", |a| {
                    a.investigate_selected_alert();
                });
                menu.add("Pin alert to investigation", "m", |a| {
                    a.pin_selected_alert();
                });
                menu.add("Filter alerts by severity", "f", |a| {
                    a.alert_detail_scroll.set(0);
                    a.configure_core(|core| core.alert_center.cycle_severity_filter());
                });
            }
            _ => menu.add("Pin current context to investigation", "M", |a| {
                a.pin_current_context();
            }),
        }
        menu.add("Navigate workspaces and views", "F2", Self::open_view_menu);
        menu.add(
            "Search packets, alerts and views",
            "Ctrl+P",
            Self::open_search,
        );
        menu.add("Open project manager", "P", Self::open_project_manager);
        menu.add("Settings and themes", ",", Self::open_settings);
        menu.add("Keyboard help", "", |a| a.show_help = true);
        self.actions = Some(menu);
    }

    pub(crate) fn action_key(&mut self, key: KeyEvent) {
        let Some(menu) = &mut self.actions else {
            return;
        };
        let last = menu.matches().count().saturating_sub(1);
        match key.code {
            KeyCode::Esc | KeyCode::F(1) => self.actions = None,
            KeyCode::Down | KeyCode::Tab => menu.selected = (menu.selected + 1).min(last),
            KeyCode::Up | KeyCode::BackTab => menu.selected = menu.selected.saturating_sub(1),
            KeyCode::Home => menu.selected = 0,
            KeyCode::End => menu.selected = last,
            KeyCode::Backspace => {
                menu.query.pop();
                menu.selected = 0;
            }
            KeyCode::Char(c)
                if (key.modifiers - KeyModifiers::SHIFT).is_empty() && menu.query.len() < 80 =>
            {
                menu.query.push(c);
                menu.selected = 0;
            }
            KeyCode::Enter => {
                let run = menu.matches().nth(menu.selected).map(|item| item.run);
                if let Some(command) = run {
                    self.actions = None;
                    command(self);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/actions.rs"]
mod tests;
