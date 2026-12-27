//! Presentation-only proof of Java invocation selection. Never infer a
//! missing API or a runtime check from the spelling of a class or method.
use super::{OBJECT, TypeHierarchy, platform_exceptions, platform_source_declarations};
use std::collections::HashSet;
use std::sync::OnceLock;

// The SDK table is shared across projects. Sort borrowed keys only once so
// testing a name touches just its overloads, never the entire SDK per call.
struct SdkMethods {
    keys: Vec<&'static str>,
    generic: Vec<bool>,
}

impl SdkMethods {
    fn get() -> Option<&'static Self> {
        static TABLE: OnceLock<Option<SdkMethods>> = OnceLock::new();
        TABLE
            .get_or_init(|| {
                use sha2::{Digest, Sha256};
                let facts = platform_source_declarations();
                let mut rows = include_str!("../data/android-35-cast-exclusions.txt").lines();
                let (hash, count) = rows.next()?.split_once(' ')?;
                let digest = Sha256::digest(include_bytes!(
                    "../data/android-35-source-declarations.json"
                ));
                if !facts.complete
                    || facts.schema != 1
                    || facts.android_jar_sha256 != platform_exceptions().sha256
                    || facts.class_count != facts.classes.len()
                    || facts.method_count != facts.methods.len()
                    || hash != format!("{digest:x}")
                {
                    return None;
                }
                let mut keys: Vec<_> = facts.methods.keys().map(String::as_str).collect();
                keys.sort_unstable();
                let mut generic = vec![false; keys.len()];
                let mut next = 0;
                let mut excluded = 0;
                for row in rows {
                    let (start, end) = row.split_once(' ')?;
                    let start = start.parse::<usize>().ok()?;
                    let end = end.parse::<usize>().ok()?;
                    if start < next || start > end {
                        return None;
                    }
                    generic.get_mut(start..=end)?.fill(true);
                    excluded += end + 1 - start;
                    next = end + 1;
                }
                if count.parse::<usize>().ok()? != excluded {
                    return None;
                }
                Some(Self { keys, generic })
            })
            .as_ref()
    }

    fn family(
        &self,
        owner: &str,
        name: &str,
        args: &[String],
        ret: &str,
        is_static: bool,
    ) -> Family {
        let facts = platform_source_declarations();
        let Some(flags) = facts.classes.get(owner) else {
            return Family::Unknown;
        };
        let prefix = format!("{owner}->{name}(");
        let start = self.keys.partition_point(|key| *key < prefix.as_str());
        let mut result = Family::Absent;
        for (i, key) in self.keys.iter().enumerate().skip(start) {
            let Some(tail) = key.strip_prefix(&prefix) else {
                break;
            };
            let Some((parameters, returned)) = tail.split_once(')') else {
                return Family::Unknown;
            };
            let declaration = &facts.methods[*key];
            let access = declaration.access_flags;
            if access & 0x80 != 0 {
                return Family::Unknown;
            }
            let Some(arity) = parameter_count(parameters) else {
                return Family::Unknown;
            };
            if arity != args.len() {
                continue;
            }
            if flags & 1 == 0
                || owner.contains('$')
                || self.generic[i]
                || access & 1 == 0
                || access & (0x40 | 0x1000) != 0
                || (access & 8 != 0) != is_static
                || returned != ret
                || !parameters
                    .bytes()
                    .eq(args.iter().flat_map(|arg| arg.bytes()))
                || result != Family::Absent
            {
                return Family::Unknown;
            }
            result = Family::Exact;
        }
        result
    }
}

fn parameter_count(mut params: &str) -> Option<usize> {
    let mut count = 0;
    while !params.is_empty() {
        let base = params.trim_start_matches('[');
        params = if base.starts_with('L') {
            base.split_once(';')?.1
        } else {
            base.get(1..)?
        };
        count += 1;
    }
    Some(count)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Absent,
    Exact,
    Unknown,
}

impl TypeHierarchy {
    fn cast_family(
        &self,
        owner: &str,
        name: &str,
        args: &[String],
        ret: &str,
        is_static: bool,
    ) -> Family {
        if self.ambiguous.contains(owner) || self.override_ambiguous_owners.contains(owner) {
            return Family::Unknown;
        }
        if !self.loaded_owners.contains(owner) {
            if !self.unshadowed_sdk_type(owner) {
                return Family::Unknown;
            }
            return SdkMethods::get().map_or(Family::Unknown, |sdk| {
                sdk.family(owner, name, args, ret, is_static)
            });
        }
        let Some(summary) = self.loaded_call_families.get(owner) else {
            // The project-wide readability index is deliberately dropped
            // above its memory budget. Check just this loaded class instead.
            let Some(project) = self.cast_classes.upgrade() else {
                return Family::Unknown;
            };
            let Some(binary_name) = owner.strip_prefix('L').and_then(|s| s.strip_suffix(';'))
            else {
                return Family::Unknown;
            };
            let key = binary_name.replace('/', ".");
            let Some(class) = project.get(&key) else {
                return Family::Unknown;
            };
            if class.descriptor.as_ref() != owner || class.methods.len() > 2048 {
                return Family::Unknown;
            }
            let mut family = Family::Absent;
            for m in class.methods.iter().filter(|m| m.name.as_ref() == name) {
                if m.access_flags & 0x80 != 0 {
                    return Family::Unknown;
                }
                if m.parameters.len() != args.len() {
                    continue;
                }
                if family != Family::Absent
                    || class.annotations_offset != 0
                    || class.access_flags & 1 == 0
                    || m.declaring_type != class.descriptor
                    || m.access_flags & 1 == 0
                    || m.access_flags & (0x40 | 0x1000) != 0
                    || (m.access_flags & 8 != 0) != is_static
                    || m.return_type.as_ref() != ret
                    || !m
                        .parameters
                        .iter()
                        .map(|p| p.as_ref())
                        .eq(args.iter().map(String::as_str))
                {
                    return Family::Unknown;
                }
                family = Family::Exact;
            }
            return family;
        };
        if summary.varargs_names.contains(name) || summary.generic_class {
            return Family::Unknown;
        }
        let Some(candidate) = summary
            .methods
            .get(name)
            .and_then(|family| family.get(&args.len()))
        else {
            return Family::Absent;
        };
        let Some(method) = candidate else {
            return Family::Unknown;
        };
        if !summary.public
            || method.access_flags & 1 == 0
            || method.access_flags & (0x40 | 0x80 | 0x1000) != 0
            || (method.access_flags & 8 != 0) != is_static
            || method.annotated
            || method.generic_method
            || method.return_type.as_ref() != ret
            || !method
                .parameters
                .iter()
                .map(|x| x.as_ref())
                .eq(args.iter().map(String::as_str))
        {
            return Family::Unknown;
        }
        Family::Exact
    }

    /// Check the full visible family at the proposed static receiver type.
    /// No overload, shadow, bridge or missing branch may change selection.
    pub(crate) fn cast_cleanup_call(
        &self,
        owner: &str,
        name: &str,
        args: &[String],
        ret: &str,
        is_static: bool,
    ) -> bool {
        if name == "<init>" {
            return !is_static
                && ret == "V"
                && self.loaded_owners.contains(owner)
                && self.cast_family(owner, name, args, ret, false) == Family::Exact;
        }
        let mut pending = vec![owner];
        let mut seen = HashSet::new();
        let mut edges = 0;
        let mut found = false;
        while let Some(current) = pending.pop() {
            if !seen.insert(current) {
                continue;
            }
            if seen.len() > 256 || self.ambiguous.contains(current) {
                return false;
            }
            if current == OBJECT && self.unshadowed_sdk_type(OBJECT) {
                if matches!(
                    name,
                    "clone"
                        | "equals"
                        | "finalize"
                        | "getClass"
                        | "hashCode"
                        | "notify"
                        | "notifyAll"
                        | "toString"
                        | "wait"
                ) {
                    return false;
                }
                continue;
            }
            if matches!(current, "Ljava/io/Serializable;" | "Ljava/lang/Cloneable;")
                && self.unshadowed_sdk_type(current)
            {
                continue;
            }
            let Some(entry) = self.entries.get(current) else {
                return false;
            };
            match self.cast_family(current, name, args, ret, is_static) {
                Family::Absent => {}
                Family::Exact if !found && (!is_static || current == owner) => found = true,
                _ => return false,
            }
            edges += entry.interfaces.len() + usize::from(entry.superclass.is_some());
            if edges > 1024 {
                return false;
            }
            pending.extend(entry.superclass.iter().map(|s| s.as_ref()));
            pending.extend(entry.interfaces.iter().map(|s| s.as_ref()));
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_proof_is_exact_and_excludes_generic_or_overloaded_methods() {
        let h = TypeHierarchy::from_classes([]).unwrap();
        let object = "Ljava/lang/Object;".to_string();
        let string = "Ljava/lang/String;".to_string();
        let bridge = [object.clone(), string.clone()];
        let web = "Landroid/webkit/WebView;";
        assert!(h.cast_cleanup_call(web, "addJavascriptInterface", &bridge, "V", false));
        assert!(!h.cast_cleanup_call(web, "addJavascriptInterface", &bridge, "V", true));
        assert!(!h.cast_cleanup_call(web, "addJavascriptInterface", &bridge, "I", false));
        assert!(!h.cast_cleanup_call(web, "unknown", &bridge, "V", false));
        assert!(h.cast_cleanup_call(
            "Landroid/widget/TextView;",
            "setContentDescription",
            &["Ljava/lang/CharSequence;".into()],
            "V",
            false
        ));
        assert!(!h.cast_cleanup_call(
            "Landroid/widget/TextView;",
            "setText",
            &["Ljava/lang/CharSequence;".into()],
            "V",
            false
        ));
        assert!(!h.cast_cleanup_call(
            "Ljava/lang/String;",
            "valueOf",
            std::slice::from_ref(&object),
            &string,
            true
        ));
        assert!(!h.cast_cleanup_call(
            "Ljava/util/Objects;",
            "requireNonNull",
            std::slice::from_ref(&object),
            &object,
            true
        ));
        assert!(!h.cast_cleanup_call("Ljava/util/List;", "add", &[object], "Z", false));
        assert_eq!(
            parameter_count("[Ljava/lang/Object;[[IB[[Ljava/lang/String;"),
            Some(4)
        );
    }

    #[test]
    fn project_lookup_preserves_overloads_after_the_family_budget_and_releases_classes() {
        use std::{collections::BTreeMap, sync::Arc};
        let mut class = crate::native_dex::parse(include_bytes!("../tests/fixtures/hello.dex"))
            .unwrap()
            .classes
            .remove(0);
        class.descriptor = "Lsample/SecureWebView;".into();
        class.superclass = Some("Landroid/webkit/WebView;".into());
        class.access_flags = 1;
        let mut overload = class.methods.pop().unwrap();
        overload.declaring_type = class.descriptor.clone();
        overload.name = "addJavascriptInterface".into();
        overload.parameters = vec!["Lsample/Bridge;".into(), "Ljava/lang/String;".into()];
        overload.return_type = "V".into();
        overload.access_flags = 1;
        class.methods.clear();
        let classes = Arc::new(BTreeMap::from([("sample.SecureWebView".into(), class)]));
        let mut h = TypeHierarchy::from_classes(classes.values()).unwrap();
        h.loaded_call_families = Arc::new(Default::default());
        h.cast_classes = Arc::downgrade(&classes);
        let args = ["Ljava/lang/Object;".into(), "Ljava/lang/String;".into()];
        let allowed = |h: &TypeHierarchy| {
            h.cast_cleanup_call(
                "Lsample/SecureWebView;",
                "addJavascriptInterface",
                &args,
                "V",
                false,
            )
        };
        assert!(allowed(&h));
        let mut table = Arc::try_unwrap(classes).unwrap();
        assert!(h.cast_classes.upgrade().is_none());
        assert!(!allowed(&h));
        table
            .get_mut("sample.SecureWebView")
            .unwrap()
            .methods
            .push(overload);
        let overloaded = Arc::new(table);
        h.cast_classes = Arc::downgrade(&overloaded);
        assert!(!allowed(&h));
    }

    #[test]
    fn unloaded_call_families_retain_argument_casts() {
        let hierarchy = TypeHierarchy::from_classes([]).unwrap();
        for owner in ["Lsample/Unknown;", "Ljava/lang/Object;"] {
            assert!(!hierarchy.cast_cleanup_call(
                owner,
                "accept",
                &["Ljava/lang/Object;".into()],
                "V",
                true,
            ));
        }
    }
}
