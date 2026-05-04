// PhishGuard - Frontend JavaScript
// Handles animations, form submission UX, and interactive elements.
// AI Assistance: This file was developed with assistance from Google Gemini (Antigravity).

document.addEventListener('DOMContentLoaded', () => {

    // ── Mobile Navigation Toggle ────────────────────────
    const navToggle = document.getElementById('nav-toggle');
    const navLinks = document.querySelector('.nav-links');
    if (navToggle && navLinks) {
        navToggle.addEventListener('click', () => {
            navLinks.classList.toggle('active');
        });
    }

    // ── Scanner Form Submit Animation ───────────────────
    const scannerForm = document.getElementById('scanner-form');
    const scanBtn = document.getElementById('scan-btn');
    const scanningIndicator = document.getElementById('scanning-indicator');

    if (scannerForm && scanBtn) {
        scannerForm.addEventListener('submit', (e) => {
            const urlInput = document.getElementById('url-input');
            if (!urlInput || !urlInput.value.trim()) {
                e.preventDefault();
                urlInput.focus();
                return;
            }
            scanBtn.disabled = true;
            scanBtn.querySelector('.btn-text').textContent = 'Scanning...';
            scanBtn.querySelector('.btn-icon').textContent = '⏳';
            if (scanningIndicator) {
                scanningIndicator.style.display = 'block';
            }
        });
    }

    // ── Risk Gauge Animation ────────────────────────────
    const gaugeValue = document.getElementById('gauge-value');
    if (gaugeValue) {
        const target = parseFloat(gaugeValue.dataset.target) || 0;
        animateCounter(gaugeValue, 0, target, 1500, true);
    }

    // ── Stat Counter Animations ─────────────────────────
    const statValues = document.querySelectorAll('.stat-value[data-count]');
    if (statValues.length > 0) {
        const observer = new IntersectionObserver((entries) => {
            entries.forEach(entry => {
                if (entry.isIntersecting) {
                    const el = entry.target;
                    const target = parseInt(el.dataset.count) || 0;
                    animateCounter(el, 0, target, 1000, false);
                    observer.unobserve(el);
                }
            });
        }, { threshold: 0.5 });

        statValues.forEach(el => observer.observe(el));
    }

    // ── Flash message auto-dismiss ──────────────────────
    const flashes = document.querySelectorAll('.flash');
    flashes.forEach(flash => {
        setTimeout(() => {
            flash.style.opacity = '0';
            flash.style.transform = 'translateY(-10px)';
            setTimeout(() => flash.remove(), 300);
        }, 5000);
    });
});

// ── Counter Animation Utility ───────────────────────────
function animateCounter(element, start, end, duration, showDecimal) {
    const startTime = performance.now();

    function update(currentTime) {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        // Ease-out cubic
        const eased = 1 - Math.pow(1 - progress, 3);
        const current = start + (end - start) * eased;

        if (showDecimal) {
            element.textContent = current.toFixed(1);
        } else {
            element.textContent = Math.round(current);
        }

        if (progress < 1) {
            requestAnimationFrame(update);
        }
    }

    requestAnimationFrame(update);
}
