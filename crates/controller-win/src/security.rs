//! Who may use what this program creates.

use std::io;

use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL, LocalFree},
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SDDL_REVISION_1,
            },
            CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, PSECURITY_DESCRIPTOR,
            PSID, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
            WinBuiltinAdministratorsSid,
        },
        System::{
            Pipes::ImpersonateNamedPipeClient,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    },
    core::{BOOL, HSTRING, Owned, PWSTR},
};

/// Creates something with the permissions written in `rules`, in SDDL.
pub fn with<T>(rules: &str, create: impl FnOnce(&SECURITY_ATTRIBUTES) -> T) -> io::Result<T> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: Windows allocates the descriptor, which is freed once it has been used.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(rules),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )?;
        let made = create(&SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: false.into(),
        });
        LocalFree(Some(HLOCAL(descriptor.0)));
        Ok(made)
    }
}

/// The account of this process, as it is written in SDDL.
pub fn account() -> io::Result<String> {
    let mut token = HANDLE::default();
    let mut buffer = [0_u64; 16]; // a user and the longest SID there can be
    let (mut used, mut text) = (0, PWSTR::null());
    // SAFETY: the token is closed when dropped, Windows writes at most the size of the buffer, which
    // is aligned, and the text it allocates is freed once copied.
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let token = Owned::new(token);
        let target = Some(buffer.as_mut_ptr().cast());
        let size = size_of_val(&buffer) as u32;
        GetTokenInformation(*token, TokenUser, target, size, &mut used)?;
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        ConvertSidToStringSidW(user.User.Sid, &mut text)?;
        let account = text.to_string();
        LocalFree(Some(HLOCAL(text.0.cast())));
        account.map_err(io::Error::other)
    }
}

/// Whether who is on the other side of the pipe has administrator now, and not only could.
pub fn is_administrator(pipe: HANDLE) -> io::Result<bool> {
    let mut group = [0_u64; 16];
    let mut size = size_of_val(&group) as u32;
    let group = PSID(group.as_mut_ptr().cast());
    let mut member = BOOL::default();
    // SAFETY: `group` has room for any SID. This thread takes the place of the client only to ask
    // about it: if it could not be itself again it would go on with the permissions of another.
    unsafe {
        CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(group), &mut size)?;
        ImpersonateNamedPipeClient(pipe)?;
        let asked = CheckTokenMembership(None, group, &mut member);
        if RevertToSelf().is_err() {
            std::process::abort();
        }
        asked?;
    }
    Ok(member.as_bool())
}
