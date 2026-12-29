// Copy buttons: <button class="copy" data-copy="text">. They're hidden
// without JavaScript (console.css), and found by delegation, so buttons
// htmx swaps in work too.
document.documentElement.classList.add("js");
document.addEventListener("click", function (e) {
  var b = e.target.closest("button.copy[data-copy]");
  if (!b || !navigator.clipboard) return;
  navigator.clipboard.writeText(b.dataset.copy).then(function () {
    var label = b.textContent;
    b.textContent = "Copied";
    setTimeout(function () { b.textContent = label; }, 1500);
  });
});

// The top bar's menus (each a <details>) close on Escape, back to their
// summary, and on a click outside them. Opening one closes the other.
document.addEventListener("click", function (e) {
  document.querySelectorAll("details.menu[open]").forEach(function (d) {
    if (!d.contains(e.target)) d.open = false;
  });
});
document.addEventListener("keydown", function (e) {
  if (e.key !== "Escape") return;
  var d = document.querySelector("details.menu[open]");
  if (!d) return;
  d.open = false;
  d.querySelector("summary").focus();
});

// A filter applies as soon as it's chosen: <select data-autosubmit>.
// Without JavaScript, the form's button applies it.
document.addEventListener("change", function (e) {
  var s = e.target.closest("select[data-autosubmit]");
  if (s && s.form) s.form.requestSubmit();
});
