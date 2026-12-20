#![windows_subsystem = "windows"]
mod check;
mod model;
use gpui::{prelude::*, *};
struct Audit;
impl Render for Audit {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .bg(rgb(0x102137))
            .text_color(rgb(0x48e3cb))
            .child("FriAudit · Preview")
    }
}
fn main() {
    Application::new().run(|cx| {
        cx.open_window(WindowOptions::default(), |_, cx| cx.new(|_| Audit))
            .unwrap();
        cx.activate(true);
    });
}
