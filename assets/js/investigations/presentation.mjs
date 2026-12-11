export function mountPresentation(container) {
  const opener = container.querySelector("[data-investigation-expand]");
  const dialog = container.querySelector("[data-investigation-dialog]");
  const workspace = container.querySelector("[data-investigation-workspace]");
  const parent = workspace.parentElement;
  const next = workspace.nextSibling;
  opener.addEventListener("click", () => {
    dialog.append(workspace);
    dialog.showModal();
    dialog.querySelector("[data-investigation-close]").focus();
  });
  dialog.querySelector("[data-investigation-close]").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => {
    parent.insertBefore(workspace, next);
    opener.focus({preventScroll:true});
  });
}
