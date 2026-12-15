<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512">
  <title>Foil</title>
  <desc>A shield in the main color for what Foil guards, scans and connections alike, with a globe's meridian and equator on it and one dark arc from this machine to its destination in the highlight, with a hard shadow.</desc>
  <defs>
    <linearGradient id="main" x1="0" y1="0" x2="1" y2="1">
      <stop stop-color="{{ icon_main }}"/>
      <stop offset="1" stop-color="{{ icon_main_end }}"/>
    </linearGradient>
    <path id="shield" d="M256 84L404 134V258C404 346 338 402 256 430C174 402 108 346 108 258V134Z" stroke-linejoin="round" stroke-width="24"/>
    <clipPath id="inside">
      <use href="#shield"/>
    </clipPath>
  </defs>
  <g transform="translate(256 256) scale(1.2) translate(-256 -256)">
    <!-- The shield; one hard shadow. -->
    <use href="#shield" fill="{{ icon_shadow }}" stroke="{{ icon_shadow }}" transform="translate(0 10)"/>
    <use href="#shield" fill="url(#main)" stroke="url(#main)"/>
    <!-- A meridian and the equator. -->
    <g clip-path="url(#inside)" fill="none" stroke="{{ icon_shadow }}" stroke-width="13" opacity=".3">
      <ellipse cx="256" cy="246" rx="68" ry="200"/>
      <path d="M90 246H422"/>
    </g>
    <!-- The connection: from here to where it lands. -->
    <path d="M186 318C192 178 290 150 342 200" fill="none" stroke="{{ icon_shadow }}" stroke-width="24" stroke-linecap="round"/>
    <circle cx="186" cy="318" r="31" fill="{{ icon_shadow }}"/>
    <circle cx="342" cy="200" r="37" fill="{{ icon_shadow }}"/>
    <circle cx="342" cy="200" r="22" fill="{{ icon_mark }}"/>
  </g>
</svg>
