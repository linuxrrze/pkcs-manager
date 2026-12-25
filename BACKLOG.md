# Backlog

- **Delete an (empty) entry under TOKENS.** There is no way to remove an entry
  from the list, for example a "New token" that is not initialised.
  - PKCS#11 has no function to delete a token or a slot; it can only initialise
    a token again, which erases it.
  - SoftHSM always offers one token that is not initialised, so that entry can
    only be hidden. Its other tokens can be deleted with
    `softhsm2-util --delete-token`, outside PKCS#11.
  - To decide: hide entries that are not initialised (with a way to show them
    again), really delete SoftHSM tokens, or both.
- **The program shows the default icon (gears) on Linux, not its own.**
  - Likely cause, not verified yet: the program never tells the desktop its
    application ID (`slint::set_xdg_app_id`). Wayland desktops use that ID to
    find `pkcs11-manager.desktop`, and with it the icon.
  - The icon also needs the installed package: started from `target/`, there is
    no desktop file to find.
  - To check: Wayland and X11, the window list as well as the menu.
