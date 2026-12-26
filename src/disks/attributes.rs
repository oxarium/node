//! Extended attributes: those that an app may have made, and access rules (POSIX ACLs).

use std::ffi::CStr;
use std::os::fd::AsFd;

use rustix::fs::{XattrFlags, fgetxattr, flistxattr, flistxattr_query, fsetxattr};
use rustix::io::Errno;

use super::Error;
use super::list::Attribute;

/// Names and values of one file, at most. What is above is left out.
const LIMIT: usize = 64 << 10;
const RULES: [&[u8]; 2] = [b"system.posix_acl_access", b"system.posix_acl_default"];

fn wanted(name: &[u8]) -> bool {
    name.starts_with(b"user.") || RULES.contains(&name)
}

/// By name, and how many were left out.
pub fn of(file: impl AsFd) -> Result<(Vec<Attribute>, u64), Error> {
    // Most files have none.
    if matches!(flistxattr_query(&file), Ok(0) | Err(Errno::NOTSUP)) {
        return Ok((Vec::new(), 0));
    }
    let mut names = vec![0; LIMIT];
    let length = match flistxattr(&file, names.as_mut_slice()) {
        Ok(length) => length,
        // More names than fit.
        Err(Errno::RANGE | Errno::TOOBIG) => return Ok((Vec::new(), 1)),
        Err(e) => return Err(Error::disk("the attributes of a file", e.into())),
    };
    let (mut attributes, mut left_out, mut room) = (Vec::new(), 0, LIMIT);
    for name in names[..length].split_inclusive(|b| *b == 0) {
        let Ok(name) = CStr::from_bytes_with_nul(name) else { continue };
        if !wanted(name.to_bytes()) {
            continue;
        }
        // With no room at all it would ask for the length only.
        let mut value = vec![0; room.saturating_sub(name.to_bytes().len())];
        let read = if value.is_empty() { Err(Errno::RANGE) } else { fgetxattr(&file, name, value.as_mut_slice()) };
        match read {
            Ok(length) => {
                value.truncate(length);
                value.shrink_to_fit();
                room -= name.to_bytes().len() + length;
                attributes.push(Attribute { name: name.to_bytes().to_vec(), value });
            }
            // Gone meanwhile.
            Err(Errno::NODATA) => {}
            Err(Errno::RANGE | Errno::TOOBIG) => left_out += 1,
            Err(e) => return Err(Error::disk("an attribute of a file", e.into())),
        }
    }
    attributes.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok((attributes, left_out))
}

/// Gives them to a file. Returns how many of them its file system does not take.
pub fn set(file: impl AsFd, attributes: &[Attribute]) -> Result<u64, Error> {
    let mut left_out = 0;
    for Attribute { name, value } in attributes {
        // Whatever else a list may say one day: nothing here gives a file rights by a name like this.
        let set = if wanted(name) {
            fsetxattr(&file, name.as_slice(), value, XattrFlags::empty())
        } else {
            Err(Errno::NOTSUP)
        };
        match set {
            Ok(()) => {}
            Err(Errno::NOTSUP | Errno::PERM | Errno::INVAL | Errno::RANGE) => left_out += 1,
            Err(e) => return Err(Error::disk("an attribute of a file", e.into())),
        }
    }
    Ok(left_out)
}
