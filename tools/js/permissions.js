/**
 * Basework — Unix Permission Calculator
 * Bit IDs: or, ow, ox (owner r/w/x), gr, gw, gx (group), tr, tw, tx (other)
 * Special: setuid, setgid, sticky
 */

const BIT_IDS = ['or','ow','ox','gr','gw','gx','tr','tw','tx'];
const SPECIAL_IDS = ['setuid','setgid','sticky'];

function isChecked(id) {
  return document.getElementById(id).checked;
}

function toggleBit(id) {
  const cb = document.getElementById(id);
  cb.checked = !cb.checked;
  const isSpecial = SPECIAL_IDS.includes(id);
  const toggleEl = document.getElementById('toggle-' + id);
  if (cb.checked) {
    toggleEl.classList.add('active');
  } else {
    toggleEl.classList.remove('active');
  }
  compute();
}

function setPreset(owner, group, other, setuid, setgid, sticky) {
  // Uncheck all first
  [...BIT_IDS, ...SPECIAL_IDS].forEach(id => {
    document.getElementById(id).checked = false;
    document.getElementById('toggle-' + id).classList.remove('active');
  });

  function applyTriple(val, r, w, x) {
    if (val & 4) { document.getElementById(r).checked = true; document.getElementById('toggle-' + r).classList.add('active'); }
    if (val & 2) { document.getElementById(w).checked = true; document.getElementById('toggle-' + w).classList.add('active'); }
    if (val & 1) { document.getElementById(x).checked = true; document.getElementById('toggle-' + x).classList.add('active'); }
  }

  applyTriple(owner, 'or', 'ow', 'ox');
  applyTriple(group, 'gr', 'gw', 'gx');
  applyTriple(other, 'tr', 'tw', 'tx');

  if (setuid) { document.getElementById('setuid').checked = true; document.getElementById('toggle-setuid').classList.add('active'); }
  if (setgid) { document.getElementById('setgid').checked = true; document.getElementById('toggle-setgid').classList.add('active'); }
  if (sticky) { document.getElementById('sticky').checked = true;  document.getElementById('toggle-sticky').classList.add('active'); }

  compute();
}

function compute() {
  const or = isChecked('or'), ow = isChecked('ow'), ox = isChecked('ox');
  const gr = isChecked('gr'), gw = isChecked('gw'), gx = isChecked('gx');
  const tr = isChecked('tr'), tw = isChecked('tw'), tx = isChecked('tx');
  const su = isChecked('setuid'), sg = isChecked('setgid'), st = isChecked('sticky');

  // Octal digits
  const ownerOctal   = (or ? 4 : 0) + (ow ? 2 : 0) + (ox ? 1 : 0);
  const groupOctal   = (gr ? 4 : 0) + (gw ? 2 : 0) + (gx ? 1 : 0);
  const otherOctal   = (tr ? 4 : 0) + (tw ? 2 : 0) + (tx ? 1 : 0);
  const specialOctal = (su ? 4 : 0) + (sg ? 2 : 0) + (st ? 1 : 0);

  const octalStr = specialOctal > 0
    ? `${specialOctal}${ownerOctal}${groupOctal}${otherOctal}`
    : `${ownerOctal}${groupOctal}${otherOctal}`;

  // Symbolic string
  // Owner execute: s (setuid + x), S (setuid, no x), x, -
  const ownerX = su ? (ox ? 's' : 'S') : (ox ? 'x' : '-');
  // Group execute: s (setgid + x), S (setgid, no x), x, -
  const groupX = sg ? (gx ? 's' : 'S') : (gx ? 'x' : '-');
  // Other execute: t (sticky + x), T (sticky, no x), x, -
  const otherX = st ? (tx ? 't' : 'T') : (tx ? 'x' : '-');

  const symbolic = [
    '-',
    or ? 'r' : '-', ow ? 'w' : '-', ownerX,
    gr ? 'r' : '-', gw ? 'w' : '-', groupX,
    tr ? 'r' : '-', tw ? 'w' : '-', otherX
  ].join('');

  document.getElementById('symbolic-output').textContent = symbolic;
  document.getElementById('octal-output').textContent    = octalStr;

  // Description
  const parts = [];

  // Special bits
  if (su) parts.push('setuid: process runs as the file\'s owner (not the calling user) — privilege escalation risk on root-owned executables');
  if (sg) parts.push('setgid: process runs as the file\'s group; on directories, new files inherit the directory\'s group');
  if (st) parts.push('sticky bit: on directories, only the file owner or root can delete/rename files (e.g. /tmp)');

  // Permission sets
  function descSet(r, w, x, label) {
    const perms = [r ? 'read' : '', w ? 'write' : '', x ? 'execute' : ''].filter(Boolean);
    return `${label}: ${perms.length ? perms.join(', ') : 'no permissions'}`;
  }
  parts.push(descSet(or, ow, ox, 'Owner'));
  parts.push(descSet(gr, gw, gx, 'Group'));
  parts.push(descSet(tr, tw, tx, 'Other'));

  // Security notes
  if (tw || ow) {
    if (!su && !sg && !st) {
      // Check for 777-like scenarios
      if (ow && gw && tw) {
        parts.push('⚠ World-writable: any user can modify or overwrite this file.');
      }
    }
  }
  if (su && or && !ow && !ox) {
    parts.push('Note: setuid with no execute bit — S is displayed (capital), setuid has no effect without execute.');
  }

  document.getElementById('desc-output').textContent = parts.join(' · ');
}

// Initialize output on page load
document.addEventListener('DOMContentLoaded', compute);
