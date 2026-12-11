//! Just enough of BTF (the kernel's type information, /sys/kernel/btf/vmlinux) to find where a field lies in a
//! kernel structure. The eBPF program is built without CO-RE relocations, so user space looks the offsets up here
//! and hands them over in a map. The layout follows include/uapi/linux/btf.h: a header, then a type section of
//! `struct btf_type` records (12 bytes, each followed by data that depends on its kind), then a string section.

use std::{fs, path::Path};

const MAGIC: u16 = 0xeb9f;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;

/// A type record: its kind, name, `info` word and where its trailing data starts in the type section.
struct Type {
    kind: u32,
    name_off: u32,
    vlen: usize,
    kflag: bool,
    data: usize,
}

struct Btf<'a> {
    types: &'a [u8],
    strings: &'a [u8],
    /// Index i holds type id i + 1 (id 0 is void).
    list: Vec<Type>,
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Bytes of data after a type record, by kind (btf.h: INT a u32, ARRAY a btf_array, STRUCT and UNION a
/// btf_member each, ENUM a btf_enum each, FUNC_PROTO a btf_param each, VAR a btf_var, DATASEC a btf_var_secinfo
/// each, DECL_TAG a btf_decl_tag, ENUM64 a btf_enum64 each). None for a kind this reader does not know.
fn trailing(kind: u32, vlen: usize) -> Option<usize> {
    Some(match kind {
        1 | 14 | 17 => 4,
        3 => 12,
        4 | 5 | 15 | 19 => 12 * vlen,
        6 | 13 => 8 * vlen,
        2 | 7..=12 | 16 | 18 => 0,
        _ => return None,
    })
}

impl<'a> Btf<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, String> {
        let magic = u16::from_le_bytes(data.get(0..2).ok_or("too short")?.try_into().unwrap());
        if magic != MAGIC {
            return Err(format!("not little-endian BTF (magic {magic:#06x})"));
        }
        let field = |i: usize| {
            u32_at(data, 4 + 4 * i)
                .map(|v| v as usize)
                .ok_or("header cut short")
        };
        let (hdr_len, type_off, type_len, str_off, str_len) =
            (field(0)?, field(1)?, field(2)?, field(3)?, field(4)?);
        let section = |off: usize, len: usize| {
            data.get(hdr_len + off..hdr_len + off + len)
                .ok_or_else(|| "section past the end of the data".to_string())
        };
        let (types, strings) = (section(type_off, type_len)?, section(str_off, str_len)?);
        let mut list = Vec::new();
        let mut at = 0;
        while at < types.len() {
            let (name_off, info) = (u32_at(types, at), u32_at(types, at + 4));
            let (Some(name_off), Some(info)) = (name_off, info) else {
                return Err(format!("type record cut short at byte {at}"));
            };
            let kind = (info >> 24) & 0x1f;
            let vlen = (info & 0xffff) as usize;
            let extra = trailing(kind, vlen).ok_or_else(|| format!("unknown BTF kind {kind}"))?;
            list.push(Type {
                kind,
                name_off,
                vlen,
                kflag: info >> 31 == 1,
                data: at + 12,
            });
            at += 12 + extra;
        }
        if at != types.len() {
            return Err("type section ends inside a record".into());
        }
        Ok(Self {
            types,
            strings,
            list,
        })
    }

    fn name(&self, off: u32) -> &str {
        let s = self.strings.get(off as usize..).unwrap_or_default();
        let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        std::str::from_utf8(&s[..end]).unwrap_or_default()
    }

    fn by_id(&self, id: u32) -> Option<&Type> {
        self.list.get((id as usize).checked_sub(1)?)
    }

    /// The bit offset of `member` in the struct or union `t`, looking into anonymous struct and union members.
    fn find(&self, t: &Type, member: &str, depth: u32) -> Result<Option<u32>, String> {
        if depth > 8 {
            return Ok(None);
        }
        for i in 0..t.vlen {
            let at = t.data + 12 * i;
            let (Some(name_off), Some(ty), Some(off)) = (
                u32_at(self.types, at),
                u32_at(self.types, at + 4),
                u32_at(self.types, at + 8),
            ) else {
                return Err("member record cut short".into());
            };
            // With the kind flag set, the top 8 bits hold a bitfield size and the low 24 the bit offset.
            let (bits, offset) = if t.kflag {
                (off >> 24, off & 0xff_ffff)
            } else {
                (0, off)
            };
            if name_off == 0 {
                if let Some(inner) = self
                    .by_id(ty)
                    .filter(|i| matches!(i.kind, KIND_STRUCT | KIND_UNION))
                    && let Some(o) = self.find(inner, member, depth + 1)?
                {
                    return Ok(Some(offset + o));
                }
                continue;
            }
            if self.name(name_off) == member {
                if bits != 0 {
                    return Err(format!("{member} is a bitfield"));
                }
                return Ok(Some(offset));
            }
        }
        Ok(None)
    }
}

/// The byte offset of `member` in `struct strukt`, from BTF data.
pub fn member_offset(data: &[u8], strukt: &str, member: &str) -> Result<u32, String> {
    let btf = Btf::parse(data)?;
    let t = btf
        .list
        .iter()
        .find(|t| t.kind == KIND_STRUCT && t.vlen > 0 && btf.name(t.name_off) == strukt)
        .ok_or_else(|| format!("no struct {strukt}"))?;
    let bits = btf
        .find(t, member, 0)?
        .ok_or_else(|| format!("no member {member} in struct {strukt}"))?;
    if bits % 8 != 0 {
        return Err(format!("{strukt}.{member} does not start on a byte"));
    }
    Ok(bits / 8)
}

/// The byte offset of `pid` (the thread id) in `struct task_struct` of the running kernel.
pub fn task_pid_offset(vmlinux: &Path) -> Result<u32, String> {
    let data = fs::read(vmlinux).map_err(|e| format!("read {}: {e}", vmlinux.display()))?;
    member_offset(&data, "task_struct", "pid")
}

/// The byte offset of `replace` (set for a cumulative patch, Linux 5.1 and later) in `struct klp_patch` of the running
/// kernel.
pub fn klp_patch_replace_offset(vmlinux: &Path) -> Result<u32, String> {
    let data = fs::read(vmlinux).map_err(|e| format!("read {}: {e}", vmlinux.display()))?;
    member_offset(&data, "klp_patch", "replace")
}

/// The byte offset of `patch_state` in `struct task_struct` of the running kernel (kernels built with
/// CONFIG_LIVEPATCH).
pub fn task_patch_state_offset(vmlinux: &Path) -> Result<u32, String> {
    let data = fs::read(vmlinux).map_err(|e| format!("read {}: {e}", vmlinux.display()))?;
    member_offset(&data, "task_struct", "patch_state")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds BTF data the way the kernel lays it out.
    #[derive(Default)]
    struct Builder {
        types: Vec<u8>,
        strings: Vec<u8>,
    }

    impl Builder {
        fn new() -> Self {
            Self {
                types: Vec::new(),
                strings: vec![0],
            }
        }
        fn s(&mut self, name: &str) -> u32 {
            if name.is_empty() {
                return 0;
            }
            let off = self.strings.len() as u32;
            self.strings.extend_from_slice(name.as_bytes());
            self.strings.push(0);
            off
        }
        fn words(&mut self, w: &[u32]) {
            for v in w {
                self.types.extend_from_slice(&v.to_le_bytes());
            }
        }
        fn ty(&mut self, name: &str, kind: u32, vlen: u32, kflag: bool, size: u32) {
            let n = self.s(name);
            self.words(&[n, (u32::from(kflag) << 31) | (kind << 24) | vlen, size]);
        }
        fn member(&mut self, name: &str, ty: u32, off: u32) {
            let n = self.s(name);
            self.words(&[n, ty, off]);
        }
        fn build(&self) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&MAGIC.to_le_bytes());
            out.extend_from_slice(&[1, 0]);
            for v in [
                24u32,
                0,
                self.types.len() as u32,
                self.types.len() as u32,
                self.strings.len() as u32,
            ] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.extend_from_slice(&self.types);
            out.extend_from_slice(&self.strings);
            out
        }
    }

    /// 1 int; 2 an enum and 3 a function prototype, to be skipped; 4 an anonymous union; 5 struct task_struct;
    /// 6 a forward declaration of another task_struct, which must not be taken for it.
    fn sample() -> Vec<u8> {
        let mut b = Builder::new();
        b.ty("int", 1, 0, false, 4);
        b.words(&[0x0100_0020]);
        b.ty("e", 6, 2, false, 4);
        let (x, y) = (b.s("X"), b.s("Y"));
        b.words(&[x, 0, y, 1]);
        b.ty("", 13, 1, false, 1);
        b.words(&[0, 1]);
        b.ty("", KIND_UNION, 2, false, 8);
        b.member("tgid_like", 1, 0);
        b.member("other", 1, 0);
        b.ty("task_struct", KIND_STRUCT, 4, true, 4096);
        b.member("state", 1, 0);
        b.member("", 4, 64);
        b.member("flag", 1, (1 << 24) | 96);
        b.member("pid", 1, 2432 * 8);
        b.ty("task_struct", 7, 0, false, 0);
        b.build()
    }

    #[test]
    fn finds_direct_and_anonymous_members() {
        let d = sample();
        assert_eq!(member_offset(&d, "task_struct", "pid"), Ok(2432));
        assert_eq!(member_offset(&d, "task_struct", "state"), Ok(0));
        assert_eq!(member_offset(&d, "task_struct", "tgid_like"), Ok(8));
    }

    #[test]
    fn refuses_what_it_cannot_answer() {
        let d = sample();
        assert!(
            member_offset(&d, "task_struct", "flag")
                .unwrap_err()
                .contains("bitfield")
        );
        assert!(
            member_offset(&d, "task_struct", "nope")
                .unwrap_err()
                .contains("no member")
        );
        assert!(
            member_offset(&d, "mm_struct", "pid")
                .unwrap_err()
                .contains("no struct")
        );
        assert!(member_offset(&d[..30], "task_struct", "pid").is_err());
        let mut bad = d.clone();
        bad[0] = 0;
        assert!(
            member_offset(&bad, "task_struct", "pid")
                .unwrap_err()
                .contains("magic")
        );
        // An unknown kind stops the walk rather than misreading every record after it.
        let mut b = Builder::new();
        b.ty("odd", 31, 0, false, 0);
        assert!(
            member_offset(&b.build(), "task_struct", "pid")
                .unwrap_err()
                .contains("unknown BTF kind")
        );
    }

    /// struct task_struct holding a chain of `levels` anonymous structs, each one byte into its parent, the last
    /// holding `leaf` one byte in.
    fn nested(levels: u32) -> Vec<u8> {
        let mut b = Builder::new();
        b.ty("int", 1, 0, false, 4);
        b.words(&[0x0100_0020]);
        for i in 0..levels {
            b.ty("", KIND_STRUCT, 1, false, 8);
            if i + 1 == levels {
                b.member("leaf", 1, 8);
            } else {
                b.member("", 3 + i, 8);
            }
        }
        b.ty("task_struct", KIND_STRUCT, 1, false, 64);
        b.member("", 2, 8);
        b.build()
    }

    #[test]
    fn anonymous_members_add_up_to_eight_levels() {
        // Eight levels deep: found, at the sum of the offsets on the way.
        assert_eq!(member_offset(&nested(8), "task_struct", "leaf"), Ok(9));
        assert_eq!(member_offset(&nested(1), "task_struct", "leaf"), Ok(2));
        // Nine: past the limit, so a cycle in damaged BTF cannot recurse without end.
        assert!(
            member_offset(&nested(9), "task_struct", "leaf")
                .unwrap_err()
                .contains("no member")
        );
    }

    #[test]
    fn plain_members_of_a_kind_flag_struct_and_empty_namesakes() {
        let mut b = Builder::new();
        b.ty("int", 1, 0, false, 4);
        b.words(&[0x0100_0020]);
        // An empty struct of the same name comes first and is passed over.
        b.ty("task_struct", KIND_STRUCT, 0, false, 0);
        // With the kind flag, an offset whose low byte is set is still a plain member.
        b.ty("task_struct", KIND_STRUCT, 1, true, 64);
        b.member("pid", 1, 32);
        assert_eq!(member_offset(&b.build(), "task_struct", "pid"), Ok(4));
    }

    /// On a machine with kernel BTF, the real task_struct has a pid past its first fields.
    #[test]
    fn running_kernel_if_available() {
        let p = Path::new("/sys/kernel/btf/vmlinux");
        if p.exists() {
            let off = task_pid_offset(p).unwrap();
            assert!(off > 0 && off < 16384, "{off}");
            // struct klp_patch exists where the kernel has live patch support; `replace` follows at least the module and objects pointers.
            if let Ok(off) = klp_patch_replace_offset(p) {
                assert!((8..256).contains(&off), "{off}");
                // With live patch support every task has a patch_state.
                let ps = task_patch_state_offset(p).unwrap();
                assert!(ps > 0 && ps < 16384, "{ps}");
            }
        }
    }
}
