//! Characters outside WinAnsi in PDF reports: a subset of DejaVu Sans (`fonts/`, with its
//! licence) is embedded when a report holds any, as a composite font addressed by glyph, with
//! a `ToUnicode` map so that the text copies and searches as written. Right-to-left and
//! shaped scripts are set left to right and unshaped; every character is there.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use pdf_writer::types::{CidFontType, FontFlags, SystemInfo, UnicodeCmap};
use pdf_writer::{Finish, Name, Pdf, Rect, Ref, Str};
use subsetter::GlyphRemapper;
use ttf_parser::Face;

const DEJAVU: &[u8] = include_bytes!("fonts/DejaVuSans.ttf");
/// Name of the embedded subset (the tag marks it as one).
const BASE_NAME: &[u8] = b"RSHAAA+DejaVuSans";

static FACE: LazyLock<Option<Face<'static>>> = LazyLock::new(|| Face::parse(DEJAVU, 0).ok());

/// A glyph of the embedded font: its number there, its character and its advance in
/// thousandths of an em.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct WideGlyph {
    pub(super) id: u16,
    pub(super) c: char,
    pub(super) advance: f32,
}

fn thousandths(face: &Face<'_>, units: f32) -> f32 {
    units * 1000.0 / f32::from(face.units_per_em().max(1))
}

/// The glyph of `c`, when the font has one.
pub(super) fn glyph(c: char) -> Option<WideGlyph> {
    let face = FACE.as_ref()?;
    let id = face.glyph_index(c)?;
    let advance = f32::from(face.glyph_hor_advance(id)?);
    Some(WideGlyph {
        id: id.0,
        c,
        advance: thousandths(face, advance),
    })
}

/// The object numbers the font takes.
pub(super) struct FontRefs {
    pub(super) font: Ref,
    pub(super) descendant: Ref,
    pub(super) descriptor: Ref,
    pub(super) to_unicode: Ref,
    pub(super) file: Ref,
}

/// The embedded subset: what each glyph of the whole font is called in it.
pub(super) struct Subset {
    remapper: GlyphRemapper,
    used: BTreeMap<u16, WideGlyph>,
}

impl Subset {
    pub(super) fn new() -> Self {
        Self {
            remapper: GlyphRemapper::new(),
            used: BTreeMap::new(),
        }
    }

    pub(super) fn add(&mut self, g: WideGlyph) {
        let new = self.remapper.remap(g.id);
        self.used.insert(new, g);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.used.is_empty()
    }

    /// The two bytes that show `g` (added before).
    pub(super) fn code(&self, g: WideGlyph) -> [u8; 2] {
        self.remapper.get(g.id).unwrap_or(0).to_be_bytes()
    }

    /// Writes the font with the glyphs added.
    pub(super) fn write(&self, pdf: &mut Pdf, refs: &FontRefs) -> Result<(), String> {
        let face = FACE.as_ref().ok_or("the embedded font cannot be read")?;
        let data = subsetter::subset(DEJAVU, 0, &self.remapper)
            .map_err(|e| format!("the font cannot be subset: {e}"))?;
        let system = SystemInfo {
            registry: Str(b"Adobe"),
            ordering: Str(b"Identity"),
            supplement: 0,
        };
        pdf.type0_font(refs.font)
            .base_font(Name(BASE_NAME))
            .encoding_predefined(Name(b"Identity-H"))
            .descendant_font(refs.descendant)
            .to_unicode(refs.to_unicode);
        let mut font = pdf.cid_font(refs.descendant);
        font.subtype(CidFontType::Type2)
            .base_font(Name(BASE_NAME))
            .system_info(system)
            .font_descriptor(refs.descriptor)
            .default_width(0.0)
            .cid_to_gid_map_predefined(Name(b"Identity"));
        {
            let mut widths = font.widths();
            for (id, g) in &self.used {
                widths.consecutive(*id, [g.advance]);
            }
        }
        font.finish();
        let bbox = face.global_bounding_box();
        let scaled = |v: i16| thousandths(face, f32::from(v));
        pdf.font_descriptor(refs.descriptor)
            .name(Name(BASE_NAME))
            .flags(FontFlags::SYMBOLIC)
            .bbox(Rect::new(
                scaled(bbox.x_min),
                scaled(bbox.y_min),
                scaled(bbox.x_max),
                scaled(bbox.y_max),
            ))
            .italic_angle(0.0)
            .ascent(scaled(face.ascender()))
            .descent(scaled(face.descender()))
            .cap_height(scaled(
                face.capital_height().unwrap_or_else(|| face.ascender()),
            ))
            .stem_v(80.0)
            .font_file2(refs.file);
        let mut cmap = UnicodeCmap::<u16>::new(Name(b"Adobe-Identity-UCS"), system);
        for (id, g) in &self.used {
            cmap.pair(*id, g.c);
        }
        let cmap = cmap.finish();
        pdf.cmap(refs.to_unicode, cmap.as_slice());
        let length = i32::try_from(data.len()).map_err(|_| "the font subset is too large")?;
        pdf.stream(refs.file, &data).pair(Name(b"Length1"), length);
        Ok(())
    }
}
