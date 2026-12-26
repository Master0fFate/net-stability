# Net Stability Design System

## Product Feel

Net Stability is a desktop diagnostic tool for people who need clear network evidence before changing settings. The interface should feel calm, technical, and reversible: more maintenance console than marketing page.

## Interface

- Use the platform Tk default family and fixed-width font. The dark navigation rail (#122238) groups diagnostics above system changes. Blue (#145fbd) identifies readings and primary actions. Red is reserved for actions that write settings and errors.
- Use 24 px window margins, 16 px between white panels and 12 px inside controls. Preserve scrolling at high display scaling.
- Draw median bars on one linear scale for each phase. Keep missing values distinct from measured zero. Display loss for ICMP and failures for services.
- The task panel switches between stage progress and selectable output. Keep the error log available after a failed command.

## Interaction Rules

- Read-only diagnostics must be presented before mutation-oriented actions.
- Mutating actions must keep explicit backup and restore language and require confirmation before any background work starts.
- Confirmed mutations are non-cancellable once launched so snapshot and manifest bookkeeping cannot be interrupted by the GUI.
- npm configuration remains a separate CLI opt-in rather than part of the GUI system-repair action.
- Long-running commands stream real output and update stage state instead of hiding work behind a spinner.
- Error states use direct language and keep the log visible.

## Implementation Notes

- The GUI is standard-library Tkinter; do not add web-only dependencies for desktop UI polish.
- Command metadata, never button labels, determines confirmation, danger styling, and cancellation policy.
- Keep colors and spacing aligned with the tokens above when changing `net_stability_gui.py`.
