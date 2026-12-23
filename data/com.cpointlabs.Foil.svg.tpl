<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512">
  <title>Foil</title>
  <desc>Three sheets above each other in the main color, each with a hard shadow, for the files, the running programs and the network Foil shows, and one thread in the highlight that runs up through them from a file to the place it talks to.</desc>
  <defs>
    <linearGradient id="main" x1="0" y1="0" x2="1" y2="1">
      <stop stop-color="{{ icon_main }}"/>
      <stop offset="1" stop-color="{{ icon_main_end }}"/>
    </linearGradient>
    <path id="sheet" d="M256 -84L460 0L256 84L52 0Z" stroke-linejoin="round" stroke-width="22"/>
    <path id="thread" d="M190 366C190 264 334 250 334 148" fill="none" stroke-linecap="round"/>
  </defs>
  <!-- The sheets, from the files at the bottom to the network on top; a hard shadow under each. -->
  <use href="#sheet" y="384" fill="{{ icon_shadow }}" stroke="{{ icon_shadow }}"/>
  <use href="#sheet" y="366" fill="url(#main)" stroke="url(#main)"/>
  <use href="#sheet" y="276" fill="{{ icon_shadow }}" stroke="{{ icon_shadow }}"/>
  <use href="#sheet" y="258" fill="url(#main)" stroke="url(#main)"/>
  <use href="#sheet" y="168" fill="{{ icon_shadow }}" stroke="{{ icon_shadow }}"/>
  <use href="#sheet" y="150" fill="url(#main)" stroke="url(#main)"/>
  <!-- The thread: from a file up to where it lands. -->
  <use href="#thread" stroke="{{ icon_shadow }}" stroke-width="50"/>
  <circle cx="334" cy="148" r="46" fill="{{ icon_shadow }}"/>
  <use href="#thread" stroke="{{ icon_mark }}" stroke-width="24"/>
  <circle cx="334" cy="148" r="28" fill="{{ icon_mark }}"/>
</svg>
