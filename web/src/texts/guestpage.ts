import type { Topic } from "../help";

/** Help behind the question marks of pages/guestpage.tsx. */
export const texts = {
  page: { doc: "guest-wifi#design-the-login-page", text:
      "Editor for the page that guests see before they get access. The canvas shows the page as the firewall serves it, on a phone or a desktop.\n" +
      "\n" +
      "- Drag a component from the left onto the canvas, or click it to add it at the end.\n" +
      "- Drag a component on the canvas to move it. On a desktop, drop it at the left or right edge of another one to put them side by side.\n" +
      "- Drag the handle at the right edge to change the width.\n" +
      "- Double-click a text to edit it in place.\n" +
      "- `Delete` removes the selected component, the arrow keys move it, `Ctrl Z` undoes.\n" +
      "\n" +
      "The forms of the enabled authentication methods are always on the page, so that guests can sign in with any design. The page contains no scripts and loads everything from the firewall.",
  },
  template: { doc: "guest-wifi#design-the-login-page", text: "Design that the page starts from. Choosing one replaces the components and colors of the page. Title, welcome text, terms and methods stay. The default is Kuvryn Guard." },
  background: { doc: "guest-wifi#design-the-login-page", text: "Background color of the whole page." },
  backgroundEnd: { doc: "guest-wifi#design-the-login-page", text: "Second color, for a gradient from top to bottom. Use the same color twice for a plain background." },
  backgroundImage: { doc: "guest-wifi#design-the-login-page", text: "Image that fills the page behind the card. Uploads are scaled down to 1920 pixels and stored as WebP. The firewall serves it, so guests see it before they have access." },
  cardColor: { doc: "guest-wifi#design-the-login-page", text: "Color of the card with the components." },
  cardOpacity: { doc: "guest-wifi#design-the-login-page", text: "Opacity of the card, from 0 to 100 percent. At 0, the components stand directly on the background." },
  cardWidth: { doc: "guest-wifi#design-the-login-page", text: "Maximum width of the card, from 320 to 960 pixels. On a phone, the card has the width of the screen." },
  textColor: { doc: "guest-wifi#design-the-login-page", text: "Color of headings and text. Automatic picks a light or dark color that fits the card. If the contrast is too low, labels and inputs use the automatic color, so that guests can still sign in." },
  buttonColor: { doc: "guest-wifi#design-the-login-page", text: "Color of buttons. Their label becomes black or white, whichever has more contrast." },
  corners: { doc: "guest-wifi#design-the-login-page", text: "Corner radius of the card, from 0 to 32 pixels. Inputs and buttons get a smaller one that fits." },
  font: { doc: "guest-wifi#design-the-login-page", text: "Typeface from the device of the guest. Web fonts are not used, because guests have no internet access yet." },
  text: { doc: "guest-wifi#design-the-login-page", text: "Plain text. Each line becomes a paragraph. A heading without text of its own shows the portal title, and a text without one shows the welcome text." },
  terms: { doc: "guest-wifi#design-the-login-page", text: "Terms of use that guests accept when they connect. Each line becomes a paragraph. Empty shows no terms." },
  label: { doc: "guest-wifi#design-the-login-page", text: "Label of the input, such as `Room code` or its translation." },
  passwordLabel: { doc: "guest-wifi#design-the-login-page", text: "Label of the password input. The default is `Password`." },
  button: { doc: "guest-wifi#design-the-login-page", text: "Label of the button, for example in the language of your guests." },
  image: { doc: "guest-wifi#design-the-login-page", text: "Image to show. Uploads are scaled down to 1000 pixels and stored as WebP, up to 1 MB each. Without one, the Kuvryn Guard logo is used." },
  alt: { doc: "guest-wifi#design-the-login-page", text: "Alternative text for screen readers, such as the name of the company." },
  url: { doc: "guest-wifi#design-the-login-page", text: "URL that the button opens. Before they sign in, guests only reach addresses in the walled garden." },
  width: { doc: "guest-wifi#design-the-login-page", text: "Width of the component as a part of the card. Components that fit share a line. On a phone, each has the full width." },
  height: { doc: "guest-wifi#design-the-login-page", text: "Height in pixels, from 8 to 400. An image keeps its aspect ratio." },
  color: { doc: "guest-wifi#design-the-login-page", text: "Color of this text or button. Automatic uses the one of the page." },
  shown: { doc: "guest-wifi#design-the-login-page", text: "Show this component before login, after login, or both. After login, guests see how long their session lasts, and buttons to continue and to disconnect." },
} satisfies Record<string, Topic>;
