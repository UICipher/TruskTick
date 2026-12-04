/*
 * TrustTick: "The team" section.
 *
 * EDIT THIS FILE ONLY to fill in the team. For each person put the real
 * name and links. Leave a link as "" and it shows as a dashed "coming soon"
 * link instead of a broken one.
 *
 *   github:   "https://github.com/their-username"
 *   email:    "name@example.com"            (turns into a mailto: link)
 *   linkedin: "https://www.linkedin.com/in/their-handle"
 *   photo:    "img/name.jpg"                (optional, shows instead of initials)
 */
const TEAM = [
  {
    name: "Umar Imran",
    role: "Team AegisAI",
    github: "https://github.com/UICipher",
    email: "umerimran1882@gmail.com",
    linkedin: "https://www.linkedin.com/in/umar-imran-65538738a",
    photo: ""
  },
  {
    name: "Tehreem Fatima",
    role: "Team AegisAI",
    github: "https://github.com/infosec8844/CYS_03",
    email: "afzalfatima380@gmail.com",
    linkedin: "https://www.linkedin.com/in/tehreem-f-65b0893a3",
    photo: ""
  },
  {
    name: "Muhammad Zohaib",
    role: "Team AegisAI",
    github: "https://github.com/Zaibii987/Zaibii987-Zaibii987",
    email: "maharzohaibbrother@gmail.com",
    linkedin: "https://www.linkedin.com/in/muhammad-zohaib-373827409",
    photo: ""
  },
  {
    name: "Aresha Shahid",
    role: "Team AegisAI",
    github: "",
    email: "areshashahid1@gmail.com",
    linkedin: "https://www.linkedin.com/in/aresha-shahid-018510390",
    photo: ""
  }
];

(function renderTeam() {
  const list = document.getElementById("teamList");
  if (!list) return;

  const esc = function (s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  };

  function link(label, href, external) {
    if (!href) {
      return '<a class="pending" href="#team" title="Link coming soon" data-pending="1">' + label + "</a>";
    }
    const attrs = external ? ' target="_blank" rel="noopener noreferrer"' : "";
    return '<a href="' + esc(href) + '"' + attrs + ">" + label + "</a>";
  }

  function initials(name) {
    return name.split(/\s+/).filter(Boolean).slice(0, 2).map(function (p) { return p[0]; }).join("").toUpperCase();
  }

  list.innerHTML = TEAM.map(function (m) {
    const avatar = m.photo
      ? '<img src="' + esc(m.photo) + '" alt="' + esc(m.name) + '">'
      : esc(initials(m.name));
    const mail = m.email ? "mailto:" + m.email : "";
    return (
      '<li class="member">' +
        '<div class="avatar" aria-hidden="true">' + avatar + "</div>" +
        "<div>" +
          "<h3>" + esc(m.name) + "</h3>" +
          '<p class="role">' + esc(m.role) + "</p>" +
          '<div class="links">' +
            link("GitHub", m.github, true) +
            link("Email", mail, false) +
            link("LinkedIn", m.linkedin, true) +
          "</div>" +
        "</div>" +
      "</li>"
    );
  }).join("");

  list.addEventListener("click", function (e) {
    const a = e.target.closest("a[data-pending]");
    if (a) e.preventDefault();
  });
})();
