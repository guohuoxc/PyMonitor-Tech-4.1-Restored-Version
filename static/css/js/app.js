// PyMonitor Tech 4.1 client helpers
// Group collapse preferences are stored locally in this browser only.
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('[data-confirm]').forEach((el) => {
    el.addEventListener('click', (event) => {
      if (!window.confirm(el.dataset.confirm)) event.preventDefault();
    });
  });

  document.querySelectorAll('[data-group-toggle]').forEach((button) => {
    const id = button.dataset.groupToggle;
    const content = document.querySelector(`[data-group-content="${CSS.escape(id)}"]`);
    if (!content) return;
    const key = `pymonitor.group.${id}.collapsed`;
    const collapsed = localStorage.getItem(key) === '1';
    content.classList.toggle('is-collapsed', collapsed);
    button.setAttribute('aria-expanded', String(!collapsed));
    button.querySelector('.group-heading-right').textContent = collapsed ? '点击展开' : '点击折叠';
    button.addEventListener('click', () => {
      const nextCollapsed = !content.classList.contains('is-collapsed');
      content.classList.toggle('is-collapsed', nextCollapsed);
      button.setAttribute('aria-expanded', String(!nextCollapsed));
      button.querySelector('.group-heading-right').textContent = nextCollapsed ? '点击展开' : '点击折叠';
      localStorage.setItem(key, nextCollapsed ? '1' : '0');
    });
  });
});
