/**
 * WordPress Admin Panel Interactions
 * Simulates standard WordPress admin UI behaviors for static HTML pages.
 */
(function () {
  'use strict';

  /* ─── 1. Admin Bar Dropdowns ─── */
  (function initAdminBarDropdowns() {
    var menupops = document.querySelectorAll('#wpadminbar .menupop');
    menupops.forEach(function (item) {
      item.addEventListener('mouseenter', function () {
        this.classList.add('hover');
        var a = this.querySelector('.ab-item');
        if (a) a.setAttribute('aria-expanded', 'true');
      });
      item.addEventListener('mouseleave', function () {
        this.classList.remove('hover');
        var a = this.querySelector('.ab-item');
        if (a) a.setAttribute('aria-expanded', 'false');
      });
      // Touch support
      var toggle = item.querySelector(':scope > .ab-item');
      if (toggle) {
        toggle.addEventListener('click', function (e) {
          if (!item.querySelector('.ab-sub-wrapper')) return;
          e.preventDefault();
          var open = item.classList.contains('hover');
          closeAllMenupops();
          if (!open) {
            item.classList.add('hover');
            toggle.setAttribute('aria-expanded', 'true');
          }
        });
      }
    });
    function closeAllMenupops() {
      menupops.forEach(function (m) {
        m.classList.remove('hover');
        var a = m.querySelector('.ab-item');
        if (a) a.setAttribute('aria-expanded', 'false');
      });
    }
    document.addEventListener('click', function (e) {
      if (!e.target.closest('#wpadminbar')) closeAllMenupops();
    });
  })();

  /* ─── 2. Sidebar Collapse ─── */
  (function initSidebarCollapse() {
    var btn = document.getElementById('collapse-button');
    if (!btn) return;
    btn.addEventListener('click', function () {
      document.body.classList.toggle('folded');
      var expanded = !document.body.classList.contains('folded');
      btn.setAttribute('aria-expanded', String(expanded));
      btn.setAttribute('aria-label', expanded ? 'Collapse Main menu' : 'Expand Main menu');
    });
  })();

  /* ─── 3. Sidebar Submenu Toggle (for folded mode) ─── */
  (function initSidebarHover() {
    var items = document.querySelectorAll('#adminmenu li.wp-has-submenu');
    items.forEach(function (li) {
      li.addEventListener('mouseenter', function () {
        if (document.body.classList.contains('folded') || window.innerWidth <= 960) {
          this.classList.add('opensub');
        }
      });
      li.addEventListener('mouseleave', function () {
        this.classList.remove('opensub');
      });
    });
  })();

  /* ─── 4. Screen Options Panel Toggle ─── */
  (function initScreenOptions() {
    var link = document.getElementById('show-settings-link');
    var wrap = document.getElementById('screen-options-wrap');
    if (!link || !wrap) return;
    link.addEventListener('click', function () {
      var hidden = wrap.classList.contains('hidden');
      wrap.classList.toggle('hidden');
      wrap.removeAttribute('tabindex');
      link.setAttribute('aria-expanded', String(hidden));
      if (hidden) {
        wrap.style.display = '';
        wrap.style.overflow = 'hidden';
        wrap.style.height = '0';
        var h = wrap.scrollHeight + 'px';
        requestAnimationFrame(function () {
          wrap.style.transition = 'height .15s ease';
          wrap.style.height = h;
          setTimeout(function () {
            wrap.style.height = '';
            wrap.style.overflow = '';
            wrap.style.transition = '';
          }, 160);
        });
      }
      // Close Help if open
      var helpWrap = document.getElementById('contextual-help-wrap');
      var helpLink = document.getElementById('contextual-help-link');
      if (helpWrap && !helpWrap.classList.contains('hidden')) {
        helpWrap.classList.add('hidden');
        if (helpLink) helpLink.setAttribute('aria-expanded', 'false');
      }
    });
  })();

  /* ─── 5. Help Panel Toggle ─── */
  (function initHelpPanel() {
    var link = document.getElementById('contextual-help-link');
    var wrap = document.getElementById('contextual-help-wrap');
    if (!link || !wrap) return;
    link.addEventListener('click', function () {
      var hidden = wrap.classList.contains('hidden');
      wrap.classList.toggle('hidden');
      link.setAttribute('aria-expanded', String(hidden));
      if (hidden) {
        wrap.style.display = '';
        wrap.style.overflow = 'hidden';
        wrap.style.height = '0';
        var h = wrap.scrollHeight + 'px';
        requestAnimationFrame(function () {
          wrap.style.transition = 'height .15s ease';
          wrap.style.height = h;
          setTimeout(function () {
            wrap.style.height = '';
            wrap.style.overflow = '';
            wrap.style.transition = '';
          }, 160);
        });
      }
      // Close Screen Options if open
      var soWrap = document.getElementById('screen-options-wrap');
      var soLink = document.getElementById('show-settings-link');
      if (soWrap && !soWrap.classList.contains('hidden')) {
        soWrap.classList.add('hidden');
        if (soLink) soLink.setAttribute('aria-expanded', 'false');
      }
    });

    // Help tab switching
    var tabs = wrap.querySelectorAll('.contextual-help-tabs li a');
    var panels = wrap.querySelectorAll('.help-tab-content');
    tabs.forEach(function (a) {
      a.addEventListener('click', function (e) {
        e.preventDefault();
        var target = this.getAttribute('aria-controls') || this.getAttribute('href').replace('#', '');
        wrap.querySelectorAll('.contextual-help-tabs li').forEach(function (t) { t.classList.remove('active'); });
        this.parentElement.classList.add('active');
        panels.forEach(function (p) {
          p.classList.toggle('active', p.id === target);
        });
      });
    });
  })();

  /* ─── 6. Select-All Checkbox (List Tables) ─── */
  (function initSelectAll() {
    var tables = document.querySelectorAll('.wp-list-table');
    tables.forEach(function (table) {
      var headerCbs = table.querySelectorAll('thead .check-column input[type="checkbox"], tfoot .check-column input[type="checkbox"]');
      var rowCbs = table.querySelectorAll('tbody .check-column input[type="checkbox"]');
      if (!headerCbs.length || !rowCbs.length) return;

      headerCbs.forEach(function (hcb) {
        hcb.addEventListener('change', function () {
          var checked = this.checked;
          rowCbs.forEach(function (cb) { cb.checked = checked; });
          headerCbs.forEach(function (cb) { cb.checked = checked; });
          // Toggle row highlight
          rowCbs.forEach(function (cb) {
            var row = cb.closest('tr');
            if (row) row.classList.toggle('selected', checked);
          });
        });
      });

      rowCbs.forEach(function (cb) {
        cb.addEventListener('change', function () {
          var row = this.closest('tr');
          if (row) row.classList.toggle('selected', this.checked);
          var allChecked = Array.prototype.every.call(rowCbs, function (c) { return c.checked; });
          headerCbs.forEach(function (hcb) { hcb.checked = allChecked; });
        });
      });
    });
  })();

  /* ─── 7. Admin Notices Dismiss ─── */
  (function initNoticeDismiss() {
    document.querySelectorAll('.notice').forEach(function (notice) {
      if (notice.querySelector('.notice-dismiss')) return; // Already has one
      if (!notice.classList.contains('is-dismissible') && !notice.classList.contains('notice-info') &&
          !notice.classList.contains('notice-warning') && !notice.classList.contains('notice-success') &&
          !notice.classList.contains('notice-error')) return;
      notice.classList.add('is-dismissible');
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'notice-dismiss';
      btn.innerHTML = '<span class="screen-reader-text">Dismiss this notice.</span>';
      btn.addEventListener('click', function () {
        notice.style.transition = 'opacity .15s ease, height .15s ease, margin .15s ease, padding .15s ease';
        notice.style.opacity = '0';
        notice.style.height = notice.offsetHeight + 'px';
        requestAnimationFrame(function () {
          notice.style.height = '0';
          notice.style.margin = '0';
          notice.style.padding = '0';
          notice.style.overflow = 'hidden';
        });
        setTimeout(function () { notice.remove(); }, 200);
      });
      notice.appendChild(btn);
    });
  })();

  /* ─── 8. Dashboard Widget Collapse/Expand ─── */
  (function initWidgetCollapse() {
    document.querySelectorAll('.postbox .handlediv, .postbox .hndle').forEach(function (handle) {
      handle.style.cursor = 'pointer';
      handle.addEventListener('click', function () {
        var box = this.closest('.postbox');
        if (!box) return;
        box.classList.toggle('closed');
        var toggle = box.querySelector('.toggle-indicator');
        if (toggle) {
          toggle.setAttribute('aria-hidden', 'true');
        }
        var btn = box.querySelector('.handlediv');
        if (btn) {
          btn.setAttribute('aria-expanded', String(!box.classList.contains('closed')));
        }
      });
    });
  })();

  /* ─── 9. Welcome Panel Dismiss ─── */
  (function initWelcomeDismiss() {
    var close = document.querySelector('.welcome-panel-close');
    if (!close) return;
    close.addEventListener('click', function (e) {
      e.preventDefault();
      var panel = document.getElementById('welcome-panel') || this.closest('.welcome-panel');
      if (panel) {
        panel.style.transition = 'opacity .2s ease';
        panel.style.opacity = '0';
        setTimeout(function () { panel.style.display = 'none'; }, 220);
      }
    });
  })();

  /* ─── 10. Form Submit Feedback ─── */
  (function initFormFeedback() {
    // Intercept ALL forms inside the admin content area to prevent HTTP 405
    document.querySelectorAll('#wpbody-content form, #wpadminbar form').forEach(function (form) {
      form.addEventListener('submit', function (e) {
        e.preventDefault();

        // Identify what kind of form this is and provide appropriate feedback
        var btn = form.querySelector('button[type="submit"], input[type="submit"]:not(.adminbar-button)');
        if (!btn) btn = form.querySelector('input[type="submit"]');
        if (!btn) return;

        var label = btn.value || btn.textContent || '';
        label = label.trim();

        // Admin bar search
        if (form.id === 'adminbarsearch') {
          var q = form.querySelector('#adminbar-search');
          if (q && q.value.trim()) {
            showAdminNotice('Search results for: "' + escHtml(q.value.trim()) + '"', 'info');
          }
          return;
        }

        // Search forms (.search-box)
        if (form.querySelector('.search-box') || btn.classList.contains('button') && label.indexOf('Search') === 0) {
          var searchInput = form.querySelector('input[type="search"], input[type="text"][name="s"]');
          if (searchInput && searchInput.value.trim()) {
            showAdminNotice('Search results for: "' + escHtml(searchInput.value.trim()) + '"', 'info');
          }
          return;
        }

        // Quick Draft
        if (form.querySelector('#save-post') || btn.id === 'save-post') {
          var title = form.querySelector('#title');
          if (title && title.value.trim()) {
            showAdminNotice('Draft saved: "' + escHtml(title.value.trim()) + '"', 'success');
            title.value = '';
            var content = form.querySelector('#content');
            if (content) content.value = '';
          }
          return;
        }

        // Publish (post/page)
        if (label === 'Publish' || btn.id === 'publish') {
          showAdminNotice('Post published.', 'success');
          window.scrollTo({ top: 0, behavior: 'smooth' });
          return;
        }

        // Generic success for common action buttons
        if (/Save|Update|Add New|Create|Send|Download|Export/.test(label)) {
          showAdminNotice(label + ' — done.', 'success');
          window.scrollTo({ top: 0, behavior: 'smooth' });
          return;
        }

        // Fallback for any other form
        showAdminNotice('Action completed.', 'success');
      });
    });

    // Bulk Actions apply (these are input[type=submit] but outside a dedicated form sometimes)
    document.querySelectorAll('.bulkactions input[type="submit"], .bulkactions .button.action').forEach(function (applyBtn) {
      applyBtn.addEventListener('click', function (e) {
        e.preventDefault();
        var sel = this.closest('.bulkactions').querySelector('select[name^="action"]');
        if (!sel || sel.value === '-1') {
          showAdminNotice('Please select a bulk action.', 'warning');
          return;
        }
        var table = document.querySelector('.wp-list-table');
        var checked = table ? table.querySelectorAll('tbody .check-column input:checked') : [];
        if (!checked.length) {
          showAdminNotice('Please select at least one item.', 'warning');
          return;
        }
        showAdminNotice('Bulk action "' + escHtml(sel.options[sel.selectedIndex].text) + '" applied to ' + checked.length + ' item(s).', 'success');
      });
    });

    // Filter buttons (date/category filter)
    document.querySelectorAll('#post-query-submit, input[value="Filter"]').forEach(function (filterBtn) {
      filterBtn.addEventListener('click', function (e) {
        e.preventDefault();
        showAdminNotice('Filter applied.', 'info');
      });
    });
  })();

  /* ─── 11. Admin Bar Search Expand ─── */
  (function initAdminBarSearch() {
    var searchItem = document.getElementById('wp-admin-bar-search');
    if (!searchItem) return;
    var input = searchItem.querySelector('#adminbar-search');
    if (!input) return;
    input.addEventListener('focus', function () {
      searchItem.classList.add('adminbar-search-focus');
    });
    input.addEventListener('blur', function () {
      if (!this.value) searchItem.classList.remove('adminbar-search-focus');
    });
    var form = searchItem.querySelector('form');
    if (form) {
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        if (input.value.trim()) {
          showAdminNotice('Search results for: "' + escHtml(input.value.trim()) + '"', 'info');
        }
      });
    }
  })();

  /* ─── 12. Row Actions Hover (reinforce via JS in case CSS not sufficient) ─── */
  (function initRowHover() {
    document.querySelectorAll('.wp-list-table tbody tr').forEach(function (row) {
      row.addEventListener('mouseenter', function () { this.classList.add('is-hovered'); });
      row.addEventListener('mouseleave', function () { this.classList.remove('is-hovered'); });
    });
  })();

  /* ─── 13. Postbox Toggle (meta boxes, nav-menu accordion) ─── */
  (function initPostboxToggle() {
    document.querySelectorAll('.postbox .hndle, .postbox .handlediv').forEach(function (handle) {
      // Skip if already handled by widget collapse
      if (handle.closest('#dashboard-widgets')) return;
      handle.style.cursor = 'pointer';
      handle.addEventListener('click', function () {
        var box = this.closest('.postbox');
        if (box) box.classList.toggle('closed');
      });
    });
  })();

  /* ─── 14. Tab Switching (Site Health, post status filters) ─── */
  (function initTabSwitching() {
    // Site Health Status/Info tabs
    document.querySelectorAll('.health-check-tabs-wrapper .nav-tab, .nav-tab-wrapper .nav-tab').forEach(function (tab) {
      tab.addEventListener('click', function (e) {
        if (this.getAttribute('href') && this.getAttribute('href').indexOf('#') === 0) {
          e.preventDefault();
          var parent = this.closest('.health-check-tabs-wrapper') || this.closest('.nav-tab-wrapper');
          if (parent) {
            parent.querySelectorAll('.nav-tab').forEach(function (t) { t.classList.remove('nav-tab-active'); });
          }
          this.classList.add('nav-tab-active');
        }
      });
    });
  })();

  /* ─── 15. Sortable Table Columns ─── */
  (function initSortableColumns() {
    document.querySelectorAll('.wp-list-table th.sortable a, .wp-list-table th.sorted a').forEach(function (link) {
      link.addEventListener('click', function (e) {
        e.preventDefault();
        var th = this.closest('th');
        var table = this.closest('table');
        if (!th || !table) return;
        var allTh = table.querySelectorAll('th.sortable, th.sorted');
        var wasAsc = th.classList.contains('asc');
        allTh.forEach(function (t) {
          t.classList.remove('sorted', 'asc', 'desc');
          t.classList.add('sortable', 'desc');
        });
        th.classList.remove('sortable');
        th.classList.add('sorted', wasAsc ? 'desc' : 'asc');
      });
    });
  })();

  /* ─── 16. Plugin Activate/Deactivate Row Actions ─── */
  (function initPluginActions() {
    document.querySelectorAll('.plugins .row-actions .activate a, .plugins .row-actions .deactivate a').forEach(function (a) {
      a.addEventListener('click', function (e) {
        e.preventDefault();
        var row = this.closest('tr');
        if (!row) return;
        var isActivate = this.closest('.activate') !== null;
        row.classList.toggle('active', isActivate);
        row.classList.toggle('inactive', !isActivate);
        var name = row.querySelector('.plugin-title strong');
        var pName = name ? name.textContent : 'Plugin';
        showAdminNotice('Plugin <strong>' + escHtml(pName) + '</strong> ' + (isActivate ? 'activated' : 'deactivated') + '.', isActivate ? 'success' : 'info');
      });
    });
  })();

  /* ─── 17. Theme Activate ─── */
  (function initThemeActivate() {
    document.querySelectorAll('.theme-actions .activate-link, .theme-actions .button-primary').forEach(function (btn) {
      btn.addEventListener('click', function (e) {
        if (this.getAttribute('href') === '#' || !this.getAttribute('href')) {
          e.preventDefault();
          showAdminNotice('New theme activated.', 'success');
        }
      });
    });
  })();

  /* ─── 18. Delete/Trash Row Confirmation ─── */
  (function initDeleteConfirm() {
    document.querySelectorAll('.row-actions .trash a, .row-actions .delete a, .row-actions .spam a').forEach(function (a) {
      a.addEventListener('click', function (e) {
        e.preventDefault();
        var row = this.closest('tr');
        if (!row) return;
        var action = this.closest('.trash') ? 'Trash' : this.closest('.spam') ? 'Spam' : 'Delete';
        row.style.transition = 'opacity .25s ease, background-color .25s ease';
        row.style.backgroundColor = '#fcf0f1';
        row.style.opacity = '0';
        setTimeout(function () { row.style.display = 'none'; }, 300);
        showAdminNotice('1 item moved to ' + action + '.', 'success');
      });
    });
  })();

  /* ──────── Utility Functions ──────── */

  function showAdminNotice(message, type) {
    type = type || 'info';
    // Remove existing transient notices
    document.querySelectorAll('.notice.admin-js-notice').forEach(function (n) { n.remove(); });

    var notice = document.createElement('div');
    notice.className = 'notice notice-' + type + ' is-dismissible admin-js-notice';
    notice.innerHTML = '<p>' + message + '</p>';
    var dismiss = document.createElement('button');
    dismiss.type = 'button';
    dismiss.className = 'notice-dismiss';
    dismiss.innerHTML = '<span class="screen-reader-text">Dismiss this notice.</span>';
    dismiss.addEventListener('click', function () {
      notice.style.transition = 'opacity .15s ease';
      notice.style.opacity = '0';
      setTimeout(function () { notice.remove(); }, 180);
    });
    notice.appendChild(dismiss);

    // Insert at the top of the content area
    var target = document.querySelector('#wpbody-content .wrap') ||
                 document.querySelector('#wpbody-content > div:first-child') ||
                 document.getElementById('wpbody-content');
    if (target) {
      var heading = target.querySelector('h1, h2');
      if (heading && heading.parentNode === target) {
        heading.insertAdjacentElement('afterend', notice);
      } else {
        target.insertBefore(notice, target.firstChild);
      }
    }
  }

  function escHtml(str) {
    var d = document.createElement('div');
    d.appendChild(document.createTextNode(str));
    return d.innerHTML;
  }

})();
