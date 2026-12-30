# Azrty Design System

Copied from <https://claude.ai/artifact/LeUngsj1h1zFbnMNV3gh7D>, version
`1791610454-bcf5`. Do not edit these files: change the design system, then copy
them again.

- `tokens.css` is unchanged.
- `components/bundle.css` leaves out the Lucide icon font. We use `lucide-react`,
  which has the same icons and ships only the ones in use.
- `fonts` has Geist, Geist Mono and Instrument Sans, under the
  [SIL Open Font License 1.1](https://openfontlicense.org). They are part of the
  web interface because a firewall must work without internet. Their licenses are
  in `web/public/licenses` and are installed with the fonts.

Pages do not use these files. They use `../ui.tsx`, `../form.tsx` and the names
in `../index.css`.
