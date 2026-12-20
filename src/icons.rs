use gpui::*;
use std::borrow::Cow;
pub struct Symbols;
impl AssetSource for Symbols {
    fn list(&self, _: &str) -> Result<Vec<SharedString>> {
        Ok(vec![])
    }
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        let shape = match path {
            "mark" => "M12 2 3.5 5v6c0 5 3 8 8.5 11 5.5-3 8.5-6 8.5-11V5L12 2ZM8 12l3 3 5-6",
            "home" => "M3 3h7v7H3ZM14 3h7v7h-7ZM3 14h7v7H3ZM14 14h7v7h-7Z",
            "list" => "M8 4H4v17h16V4h-4m-7-2h6v4H9Zm0 9h7m-7 5h7",
            "rules" => {
                "M3 6h4m4 0h10M3 18h10m4 0h4M3 12h11m4 0h3M7 4h4v4H7zm6 12h4v4h-4zm1-6h4v4h-4z"
            }
            "report" => "M4 2h11l5 5v15H4ZM8 17v-3m4 3v-7m4 7v-5M14 3v5h5",
            "file" => "M2 6h8l2 2h10v12H2ZM2 6V4h7l2 2",
            "code" => "M7 6l-6 6 6 6m10-12 6 6-6 6M14 3l-4 18",
            "key" => "M14 3a7 7 0 1 1-2 13l-3 3H6v3H2v-5l6-6a7 7 0 0 1 6-8Zm2 5h.1",
            "web" => "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0ZM2 12h20M12 2Q3 12 12 22Q21 12 12 2",
            "lock" => "M5 10h14v11H5zm3 0V6a4 4 0 0 1 8 0v4m-4 4v3",
            "net" => "M8 2h8v6H8Zm4 6v5M5 17v-4h14v4M2 17h6v5H2zm14 0h6v5h-6z",
            "play" => "M6 3l14 9-14 9Z",
            "arrow" => "M4 12h16m-7-7 7 7-7 7",
            "scan" => "M3 8V3h5m8 0h5v5m0 8v5h-5m-8 0H3v-5M2 12h20",
            "pulse" => "M1 12h6l4-9 4 18 3-9h5",
            "down" => "M12 3v12m-5-5 5 5 5-5M3 16v5h18v-5",
            _ => return Ok(None),
        };
        Ok(Some(Cow::Owned(format!(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24"><path fill="none" stroke="white" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round" d="{shape}"/></svg>"#).into_bytes())))
    }
}
pub fn icon(name: &'static str, w: f32, color: u32) -> Svg {
    svg()
        .path(name)
        .size(px(w))
        .flex_none()
        .text_color(rgb(color))
}
