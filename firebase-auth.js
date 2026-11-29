// ==============================================================
// VICEVAULT // Direct Client-Side Firebase Auth & Cloud Firestore Engine
// ==============================================================
// 1. Direct Firebase Auth & Cloud Firestore operations (100% serverless compatible with GitHub Pages)
// 2. Dedicated 6-Digit Email OTP Slot with 15-min countdown & 60s resend cooldown
// 3. User Name, User Email, Inline OTP beneath email, Mobile Number, Password & Confirm Password
// 4. Post-Login / Post-Signup Step 2 Delivery Address Onboarding
// 5. Cloud Firestore Customer Directory for Admin Dashboard

(function() {
  'use strict';

  // Base URL for Backend API (with graceful client fallback)
  const API_BASE = (function() {
    if (window.__API_BASE__ !== undefined && window.__API_BASE__ !== null) return window.__API_BASE__;
    if (window.__BACKEND_URL__ !== undefined && window.__BACKEND_URL__ !== null) return window.__BACKEND_URL__;
    
    const loc = window.location || { hostname: 'localhost', port: '5001' };

    // When served over HTTP/HTTPS from a live server (Voroa, Render, VPS, or localhost)
    // Relative URL ('') automatically uses the exact host, port, and protocol that served the page
    if (loc.hostname && !loc.hostname.endsWith('.github.io') && loc.protocol !== 'file:') {
      return '';
    }

    // When hosted statically on GitHub Pages (sachindhabai1.github.io)
    if (loc.hostname && loc.hostname.endsWith('.github.io')) {
      return 'https://vicevault.129.121.170.187.sslip.io';
    }

    return '';
  })();

  /**
   * Universal fetch helper for VPS Node.js Backend API
   */
  async function callAuthApi(endpoint, body = {}, timeoutMs = 10000) {
    const url = `${API_BASE}${endpoint}`;
    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;

    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: controller ? controller.signal : undefined
      });
      if (timer) clearTimeout(timer);

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const err = new Error(data.error || data.message || `API request failed (${res.status})`);
        err.status = res.status;
        err.data = data;
        throw err;
      }
      return data;
    } catch (err) {
      if (timer) clearTimeout(timer);
      throw err;
    }
  }

  // State
  let activeVerificationEmail = '';
  let activeVerificationUid = '';
  let otpExpiryTime = 0;
  let otpCountdownInterval = null;
  let resendCooldownSeconds = 0;
  let resendCooldownInterval = null;
  let loginLockoutInterval = null;
  let otpLockoutInterval = null;

  // Validation helpers
  function isValidEmail(email) {
    if (!email || typeof email !== 'string') return false;
    return /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(email.trim());
  }

  function cleanIndianPhone(raw) {
    if (!raw) return '';
    const digits = String(raw).replace(/[^0-9]/g, '');
    if (digits.length === 10) return digits;
    if (digits.length === 12 && digits.startsWith('91')) return digits.slice(2);
    if (digits.length > 10) return digits.slice(-10);
    return digits;
  }

  function isValidIndianPhone(raw) {
    const cleaned = cleanIndianPhone(raw);
    return /^[6-9]\d{9}$/.test(cleaned);
  }

  /**
   * Format seconds into human readable duration: "11h 59m 45s" or "14m 20s"
   */
  function formatRemainingDuration(totalSecs) {
    const s = Math.max(0, Math.ceil(totalSecs));
    const hours = Math.floor(s / 3600);
    const mins = Math.floor((s % 3600) / 60);
    const secs = s % 60;
    if (hours > 0) {
      return `${hours}h ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
    }
    return `${mins}m ${String(secs).padStart(2, '0')}s`;
  }

  // ==========================================
  // INJECT LUXURY 6-DIGIT EMAIL OTP MODAL INTO DOM
  // ==========================================
  function ensureModals() {
    if (!document.getElementById('firebaseOtpModal')) {
      const otpModal = document.createElement('div');
      otpModal.id = 'firebaseOtpModal';
      otpModal.className = 'hidden fixed inset-0 z-[9999] flex items-center justify-center p-3.5 sm:p-4 bg-black/90 backdrop-blur-2xl transition-all duration-300';
      otpModal.innerHTML = `
        <div class="relative w-full max-w-md apple-glass-panel rounded-3xl p-6 sm:p-7 border border-[#F0D9B5]/40 shadow-2xl space-y-4 text-center bg-[#1A1A1F]/95">
          <!-- Close Button -->
          <button type="button" onclick="window.firebaseAuthService.closeOtpModal()" class="absolute top-4 right-4 w-7 h-7 rounded-full bg-white/[0.08] hover:bg-white/[0.2] text-[#86868b] hover:text-white flex items-center justify-center transition-colors cursor-pointer" title="Close">
            ✕
          </button>
          
          <!-- Brand Badge -->
          <div class="w-12 h-12 mx-auto rounded-2xl bg-[#F0D9B5]/15 border border-[#F0D9B5]/40 flex items-center justify-center text-[#F0D9B5] shadow-lg shadow-[#F0D9B5]/20">
            <i data-lucide="mail-check" class="w-6 h-6"></i>
          </div>

          <div>
            <span class="text-[10px] uppercase font-bold tracking-widest text-[#F0D9B5] bg-[#F0D9B5]/10 px-3 py-0.5 rounded-full border border-[#F0D9B5]/30">Firebase Verification</span>
            <h3 class="text-lg font-bold text-white tracking-tight mt-1">Enter 6-Digit Email OTP</h3>
            <p class="text-xs text-[#86868b] mt-1">
              Humne aapki email par 6-digit verification code bheja hai:<br>
              <span id="fbOtpTargetEmail" class="text-[#F0D9B5] font-mono font-semibold text-xs sm:text-sm">user@email.com</span>
            </p>
          </div>

          <!-- Visible 15-Minute Expiry Countdown Badge -->
          <div class="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/20 flex items-center justify-between text-xs">
            <span class="text-amber-200/90 flex items-center gap-1.5 font-medium">
              <i data-lucide="clock" class="w-4 h-4 text-amber-400"></i>
              <span>OTP Validity (15 Mins):</span>
            </span>
            <span id="fbOtpCountdownTimer" class="font-mono font-extrabold text-amber-300 text-sm">15:00</span>
          </div>

          <!-- SIX SEPARATE INPUT BOXES (ONE PER DIGIT) -->
          <div class="space-y-2.5">
            <div class="flex items-center justify-center gap-2 sm:gap-2.5 py-1" id="fbOtpBoxesContainer">
              <input type="text" inputmode="numeric" pattern="[0-9]*" maxlength="1" data-index="0" class="fb-otp-box w-11 h-13 sm:w-12 sm:h-14 text-center font-mono text-xl sm:text-2xl font-bold bg-black/80 border border-white/[0.15] rounded-xl text-white focus:outline-none focus:border-[#F0D9B5] focus:ring-1 focus:ring-[#F0D9B5] transition-all shadow-inner" autocomplete="one-time-code">
              <input type="text" inputmode="numeric" pattern="[0-9]*" maxlength="1" data-index="1" class="fb-otp-box w-11 h-13 sm:w-12 sm:h-14 text-center font-mono text-xl sm:text-2xl font-bold bg-black/80 border border-white/[0.15] rounded-xl text-white focus:outline-none focus:border-[#F0D9B5] focus:ring-1 focus:ring-[#F0D9B5] transition-all shadow-inner">
              <input type="text" inputmode="numeric" pattern="[0-9]*" maxlength="1" data-index="2" class="fb-otp-box w-11 h-13 sm:w-12 sm:h-14 text-center font-mono text-xl sm:text-2xl font-bold bg-black/80 border border-white/[0.15] rounded-xl text-white focus:outline-none focus:border-[#F0D9B5] focus:ring-1 focus:ring-[#F0D9B5] transition-all shadow-inner">
              <input type="text" inputmode="numeric" pattern="[0-9]*" maxlength="1" data-index="3" class="fb-otp-box w-11 h-13 sm:w-12 sm:h-14 text-center font-mono text-xl sm:text-2xl font-bold bg-black/80 border border-white/[0.15] rounded-xl text-white focus:outline-none focus:border-[#F0D9B5] focus:ring-1 focus:ring-[#F0D9B5] transition-all shadow-inner">
              <input type="text" inputmode="numeric" pattern="[0-9]*" maxlength="1" data-index="4" class="fb-otp-box w-11 h-13 sm:w-12 sm:h-14 text-center font-mono text-xl sm:text-2xl font-bold bg-black/80 border border-white/[0.15] rounded-xl text-white focus:outline-none focus:border-[#F0D9B5] focus:ring-1 focus:ring-[#F0D9B5] transition-all shadow-inner">
              <input type="text" inputmode="numeric" pattern="[0-9]*" maxlength="1" data-index="5" class="fb-otp-box w-11 h-13 sm:w-12 sm:h-14 text-center font-mono text-xl sm:text-2xl font-bold bg-black/80 border border-white/[0.15] rounded-xl text-white focus:outline-none focus:border-[#F0D9B5] focus:ring-1 focus:ring-[#F0D9B5] transition-all shadow-inner">
            </div>

            <!-- Clear Error Messages Container -->
            <div id="fbOtpError" class="text-rose-400 text-xs hidden text-center font-medium p-2.5 bg-rose-950/30 rounded-lg border border-rose-800/30 leading-relaxed"></div>
          </div>

          <!-- Verify Button -->
          <button type="button" id="btnFbVerifyOtp" onclick="window.firebaseAuthService.verifyEnteredOtp()" 
                  class="w-full py-3.5 rounded-full bg-gradient-to-r from-[#F0D9B5] to-[#D8BE96] hover:brightness-110 text-[#1A1A1F] font-extrabold text-xs shadow-lg shadow-[#F0D9B5]/20 transition-all flex items-center justify-center gap-2 cursor-pointer active:scale-95">
            <span id="btnFbVerifyOtpText">Verify & Unlock Account</span>
          </button>

          <!-- Security Explanations -->
          <div class="p-2.5 rounded-xl bg-black/40 border border-white/[0.06] text-[11px] text-[#86868b] space-y-1 text-left">
            <p class="font-medium text-white/90">🔒 <b>Security Rules:</b></p>
            <p>• Max <b>5 attempts</b> allowed.</p>
            <p>• Firebase Real-time Authentication protection enabled.</p>
          </div>

          <!-- Resend with 60-Second Cooldown -->
          <div class="flex items-center justify-between text-xs text-[#86868b] pt-1 border-t border-white/[0.06]">
            <span>Code nahi mila?</span>
            <button type="button" id="btnFbResendOtp" onclick="window.firebaseAuthService.resendOtp()" 
                    class="text-[#F0D9B5] font-semibold hover:underline disabled:opacity-40 disabled:no-underline cursor-pointer disabled:cursor-not-allowed">
              Resend OTP
            </button>
          </div>
          <p id="fbOtpResendStatus" class="text-[11px] text-[#86868b] hidden text-right">
            Resend available in <span id="fbOtpResendSeconds" class="font-mono text-[#F0D9B5]">60s</span>
          </p>
        </div>
      `;
      document.body.appendChild(otpModal);
      setupOtpInputHandlers('.fb-otp-box');
    }

    setupOtpInputHandlers('.modal-otp-box');
    setupOtpInputHandlers('.reg-inline-otp-box');
  }

  // ==========================================
  // SETUP 6-DIGIT BOX BEHAVIORS
  // ==========================================
  function setupOtpInputHandlers(boxSelector) {
    const boxes = document.querySelectorAll(boxSelector);
    if (!boxes || boxes.length === 0) return;

    boxes.forEach((box, idx) => {
      if (box._hasOtpListeners) return;
      box._hasOtpListeners = true;

      // 1. Input: Numbers only + auto-advance
      box.addEventListener('input', (e) => {
        const val = e.target.value.replace(/[^0-9]/g, '');
        e.target.value = val.slice(0, 1);

        if (val && idx < boxes.length - 1) {
          boxes[idx + 1].focus();
          boxes[idx + 1].select();
        }

        // Auto-verify when all 6 digits are filled
        if (boxSelector === '.reg-inline-otp-box') {
          const inlineBoxes = document.querySelectorAll('#regInlineOtpBoxes .reg-inline-otp-box');
          let code = '';
          inlineBoxes.forEach(b => { code += (b.value || '').trim(); });
          if (code.length === 6) {
            verifyOtpFromRegisterForm();
          }
        } else {
          const fullCode = getEnteredOtp();
          if (fullCode.length === 6) {
            verifyEnteredOtp();
          }
        }
      });

      // 2. Keydown: Backspace & Arrow keys
      box.addEventListener('keydown', (e) => {
        if (e.key === 'Backspace') {
          if (!box.value && idx > 0) {
            boxes[idx - 1].focus();
            boxes[idx - 1].value = '';
            e.preventDefault();
          }
        } else if (e.key === 'ArrowLeft' && idx > 0) {
          boxes[idx - 1].focus();
          boxes[idx - 1].select();
          e.preventDefault();
        } else if (e.key === 'ArrowRight' && idx < boxes.length - 1) {
          boxes[idx + 1].focus();
          boxes[idx + 1].select();
          e.preventDefault();
        }
      });

      // 3. Paste event: full 6 digits
      box.addEventListener('paste', (e) => {
        e.preventDefault();
        const clipboard = (e.clipboardData || window.clipboardData).getData('text') || '';
        const digits = clipboard.replace(/\D/g, '').slice(0, 6);
        if (!digits) return;

        for (let i = 0; i < digits.length && i < boxes.length; i++) {
          boxes[i].value = digits[i];
        }

        const nextFocus = Math.min(digits.length, boxes.length - 1);
        boxes[nextFocus].focus();
        boxes[nextFocus].select();

        if (digits.length === 6) {
          if (boxSelector === '.reg-inline-otp-box') {
            verifyOtpFromRegisterForm();
          } else {
            verifyEnteredOtp();
          }
        }
      });

      box.addEventListener('focus', () => {
        box.select();
      });
    });
  }

  function getEnteredOtp() {
    const modalBoxes = document.querySelectorAll('#authModalOtpBoxesContainer .modal-otp-box');
    let modalCode = '';
    modalBoxes.forEach(b => { modalCode += (b.value || '').trim(); });
    if (modalCode.length > 0) return modalCode;

    const popupBoxes = document.querySelectorAll('#fbOtpBoxesContainer .fb-otp-box');
    let popupCode = '';
    popupBoxes.forEach(b => { popupCode += (b.value || '').trim(); });
    return popupCode;
  }

  function clearOtpBoxes() {
    const allBoxes = document.querySelectorAll('.fb-otp-box, .modal-otp-box');
    allBoxes.forEach(b => { b.value = ''; });
    setTimeout(() => {
      const activeFirstBox = document.querySelector('#authModalOtpBoxesContainer .modal-otp-box') 
        || document.querySelector('#fbOtpBoxesContainer .fb-otp-box');
      if (activeFirstBox) {
        activeFirstBox.focus();
        activeFirstBox.select();
      }
    }, 150);
  }

  function clearInlineRegOtpBoxes() {
    const boxes = document.querySelectorAll('#regInlineOtpBoxes .reg-inline-otp-box');
    boxes.forEach(b => { b.value = ''; });
    setTimeout(() => {
      const first = document.querySelector('#regInlineOtpBoxes .reg-inline-otp-box[data-inline-index="0"]');
      if (first) {
        first.focus();
        first.select();
      }
    }, 120);
  }

  // ==========================================
  // COUNTDOWN TIMERS
  // ==========================================
  function startOtpExpiryCountdown(expiresAt) {
    if (otpCountdownInterval) clearInterval(otpCountdownInterval);
    otpExpiryTime = expiresAt || (Date.now() + 15 * 60 * 1000);

    const timerEls = [
      document.getElementById('fbOtpCountdownTimer'),
      document.getElementById('authModalCountdownTimer'),
      document.getElementById('regInlineCountdownTimer')
    ].filter(Boolean);

    const errEls = [
      document.getElementById('fbOtpError'),
      document.getElementById('authModalOtpError'),
      document.getElementById('regInlineOtpError')
    ].filter(Boolean);

    const verifyBtns = [
      document.getElementById('btnFbVerifyOtp'),
      document.getElementById('btnAuthModalVerifyOtp'),
      document.getElementById('btnVerifyRegInlineOtp')
    ].filter(Boolean);

    function tick() {
      const now = Date.now();
      const remainingMs = otpExpiryTime - now;

      if (remainingMs <= 0) {
        clearInterval(otpCountdownInterval);
        timerEls.forEach(el => {
          el.textContent = 'EXPIRED';
          el.className = 'font-mono font-bold text-rose-400 text-sm';
        });
        errEls.forEach(el => {
          el.textContent = '⏳ OTP expire ho chuka hai (15 minutes limit pass ho gayi). Kripya "Resend OTP" par tap karein.';
          el.classList.remove('hidden');
        });
        verifyBtns.forEach(b => { b.disabled = true; });
      } else {
        const mins = Math.floor(remainingMs / 60000);
        const secs = Math.floor((remainingMs % 60000) / 1000);
        const formatted = `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
        timerEls.forEach(el => {
          el.textContent = formatted;
          el.className = mins < 2 ? 'font-mono font-bold text-rose-400 text-sm animate-pulse' : 'font-mono font-extrabold text-amber-300 text-sm';
        });
        verifyBtns.forEach(b => { b.disabled = false; });
      }
    }

    tick();
    otpCountdownInterval = setInterval(tick, 1000);
  }

  function startResendCooldown(seconds = 60) {
    if (resendCooldownInterval) clearInterval(resendCooldownInterval);
    resendCooldownSeconds = seconds;

    const resendBtns = [
      document.getElementById('btnFbResendOtp'),
      document.getElementById('btnAuthModalResendOtp'),
      document.getElementById('btnResendRegInlineOtp')
    ].filter(Boolean);

    const statusEls = [
      document.getElementById('fbOtpResendStatus'),
      document.getElementById('authModalOtpResendStatus'),
      document.getElementById('regInlineResendStatus')
    ].filter(Boolean);

    const secondsEls = [
      document.getElementById('fbOtpResendSeconds'),
      document.getElementById('authModalOtpResendSeconds'),
      document.getElementById('regInlineResendSeconds')
    ].filter(Boolean);

    function tick() {
      if (resendCooldownSeconds > 0) {
        resendBtns.forEach(b => { b.disabled = true; });
        statusEls.forEach(el => el.classList.remove('hidden'));
        secondsEls.forEach(el => { el.textContent = `${resendCooldownSeconds}s`; });
        resendCooldownSeconds--;
      } else {
        clearInterval(resendCooldownInterval);
        resendBtns.forEach(b => { b.disabled = false; });
        statusEls.forEach(el => el.classList.add('hidden'));
      }
    }

    tick();
    resendCooldownInterval = setInterval(tick, 1000);
  }

  function start12HourLockoutTimer(totalSeconds) {
    if (otpLockoutInterval) clearInterval(otpLockoutInterval);
    if (loginLockoutInterval) clearInterval(loginLockoutInterval);

    let secondsLeft = Math.max(0, Math.ceil(totalSeconds));

    const errEls = [
      document.getElementById('fbOtpError'),
      document.getElementById('authModalOtpError'),
      document.getElementById('loginError'),
      document.getElementById('regInlineOtpError')
    ].filter(Boolean);

    const verifyBtns = [
      document.getElementById('btnFbVerifyOtp'),
      document.getElementById('btnAuthModalVerifyOtp'),
      document.getElementById('btnVerifyRegInlineOtp'),
      document.getElementById('btnSendRegOtp'),
      document.querySelector('#loginForm button[type="submit"]'),
      document.querySelector('#registerForm button[type="submit"]')
    ].filter(Boolean);

    const inlineBoxes = document.querySelectorAll('#regInlineOtpBoxes .reg-inline-otp-box');

    function tick() {
      if (secondsLeft > 0) {
        const timeDisplay = formatRemainingDuration(secondsLeft);
        const msg = `🔒 Aapka account lock hai (5 se zyada galat attempts). Kripya ${timeDisplay} baad try karein.`;
        
        errEls.forEach(el => {
          el.textContent = msg;
          el.classList.remove('hidden');
        });
        verifyBtns.forEach(b => { b.disabled = true; });
        inlineBoxes.forEach(b => { b.disabled = true; });
        secondsLeft--;
      } else {
        clearInterval(otpLockoutInterval);
        clearInterval(loginLockoutInterval);
        errEls.forEach(el => el.classList.add('hidden'));
        verifyBtns.forEach(b => { b.disabled = false; });
        inlineBoxes.forEach(b => { b.disabled = false; });
      }
    }

    tick();
    otpLockoutInterval = setInterval(tick, 1000);
    loginLockoutInterval = otpLockoutInterval;
  }

  // ==========================================
  // INLINE REGISTER FORM OTP LOGIC (Unified VPS Server & Gmail SMTP)
  // ==========================================
  async function sendOtpFromRegisterForm() {
    const emailInput = document.getElementById('regEmail');
    const sendBtn = document.getElementById('btnSendRegOtp');
    const sendBtnText = document.getElementById('btnSendRegOtpText');
    const inlineSection = document.getElementById('regInlineOtpSection');
    const targetEmailEl = document.getElementById('regInlineTargetEmail');
    const errEl = document.getElementById('regInlineOtpError');

    const email = emailInput ? emailInput.value.trim().toLowerCase() : '';
    if (!email || !isValidEmail(email)) {
      if (typeof showToast === 'function') {
        showToast('❌ Kripya pehle ek valid Email ID dalein (e.g. name@gmail.com).');
      }
      if (emailInput) emailInput.focus();
      return;
    }

    if (sendBtn) sendBtn.disabled = true;
    if (sendBtnText) sendBtnText.textContent = 'Sending...';
    if (errEl) errEl.classList.add('hidden');

    activeVerificationEmail = email;
    window._activeRegisterEmail = email;

    let serverSuccess = false;
    let expiry = Date.now() + (15 * 60 * 1000);

    // Strictly call Production Backend to generate HMAC OTP & deliver via Gmail SMTP
    try {
      const data = await callAuthApi('/api/auth/send-otp', { email: email });
      if (data && data.success) {
        serverSuccess = true;
        if (data.expiresAt) expiry = Number(data.expiresAt);
        window._serverOtpSent = true;

        if (typeof showToast === 'function') {
          showToast(`✉️ 6-digit OTP aapki email (${email}) par bhej diya gaya hai! Inbox check karein.`);
        }
      }
    } catch (apiErr) {
      if (apiErr.data && apiErr.data.locked) {
        const remaining = Number(apiErr.data.remainingWaitSeconds) || (12 * 3600);
        start12HourLockoutTimer(remaining);
        if (sendBtn) sendBtn.disabled = false;
        if (sendBtnText) sendBtnText.textContent = 'Send OTP';
        return;
      }

      const errMsg = apiErr.message || 'Verification email bhejne mein samasya aayi. Kripya server connection check karein.';
      if (errEl) {
        errEl.textContent = errMsg;
        errEl.classList.remove('hidden');
      }
      if (typeof showToast === 'function') {
        showToast(`❌ ${errMsg}`);
      }
      if (sendBtn) sendBtn.disabled = false;
      if (sendBtnText) sendBtnText.textContent = 'Send OTP';
      return;
    }

    if (!serverSuccess) {
      const errMsg = 'OTP email send nahi ho saka. Kripya thodi der baad dobara try karein.';
      if (errEl) {
        errEl.textContent = errMsg;
        errEl.classList.remove('hidden');
      }
      if (typeof showToast === 'function') showToast(`❌ ${errMsg}`);
      if (sendBtn) sendBtn.disabled = false;
      if (sendBtnText) sendBtnText.textContent = 'Send OTP';
      return;
    }

    // Expand inline OTP section smoothly
    if (inlineSection) {
      inlineSection.classList.remove('hidden');
    }
    if (targetEmailEl) {
      targetEmailEl.textContent = email;
    }

    // Start 15-min countdown & 60-sec cooldown
    startOtpExpiryCountdown(expiry);
    startResendCooldown(60);

    // Focus first inline box
    setTimeout(() => {
      const firstBox = document.querySelector('#regInlineOtpBoxes .reg-inline-otp-box[data-inline-index="0"]');
      if (firstBox) {
        firstBox.focus();
        firstBox.select();
      }
    }, 150);

    if (sendBtn) sendBtn.disabled = false;
    if (sendBtnText) sendBtnText.textContent = 'Resend OTP';
    if (window.lucide && typeof window.lucide.createIcons === 'function') lucide.createIcons();
  }

  async function verifyOtpFromRegisterForm() {
    const inlineSection = document.getElementById('regInlineOtpSection');
    const errEl = document.getElementById('regInlineOtpError');
    const verifyBtn = document.getElementById('btnVerifyRegInlineOtp');
    const verifyBtnText = document.getElementById('btnVerifyRegInlineOtpText');
    const emailInput = document.getElementById('regEmail');
    const emailStatusBadge = document.getElementById('regEmailStatusBadge');
    const helperText = document.getElementById('regEmailHelperText');
    const sendBtn = document.getElementById('btnSendRegOtp');

    const email = (emailInput ? emailInput.value.trim().toLowerCase() : '') || activeVerificationEmail;

    // Get 6 digits from inline boxes
    const boxes = document.querySelectorAll('#regInlineOtpBoxes .reg-inline-otp-box');
    let otp = '';
    boxes.forEach(b => { otp += (b.value || '').trim(); });

    if (!otp || otp.length !== 6 || !/^\d{6}$/.test(otp)) {
      if (errEl) {
        errEl.textContent = '❌ Kripya pura 6-digit OTP dalein.';
        errEl.classList.remove('hidden');
      }
      return;
    }

    if (!email) {
      if (errEl) {
        errEl.textContent = '❌ Kripya pehle apni email ID enter karein.';
        errEl.classList.remove('hidden');
      }
      return;
    }

    if (verifyBtn) verifyBtn.disabled = true;
    if (verifyBtnText) verifyBtnText.textContent = 'Verifying...';
    if (errEl) errEl.classList.add('hidden');

    let isOtpValid = false;
    let customToken = null;
    let serverErrMessage = '';

    // Strictly verify against Production Server HMAC & 12-hour lockout rules
    try {
      const data = await callAuthApi('/api/auth/verify-otp', { email: email, otp: otp });
      if (data && data.success) {
        isOtpValid = true;
        if (data.customToken) customToken = data.customToken;
      }
    } catch (apiErr) {
      if (apiErr.data && apiErr.data.locked) {
        const remaining = Number(apiErr.data.remainingWaitSeconds) || (12 * 3600);
        start12HourLockoutTimer(remaining);
        clearInlineRegOtpBoxes();
        if (verifyBtn) verifyBtn.disabled = false;
        if (verifyBtnText) verifyBtnText.textContent = 'Verify OTP & Unlock Email';
        return;
      }

      if (apiErr.message) {
        serverErrMessage = apiErr.message;
      }
    }

    if (!isOtpValid) {
      if (errEl) {
        errEl.textContent = serverErrMessage || 'Galat OTP! Kripya dobara check karein.';
        errEl.classList.remove('hidden');
      }
      clearInlineRegOtpBoxes();
      if (verifyBtn) verifyBtn.disabled = false;
      if (verifyBtnText) verifyBtnText.textContent = 'Verify OTP & Unlock Email';
      return;
    }

    // --- INLINE OTP VERIFICATION SUCCESSFUL ---
    window._isRegisterEmailVerified = true;
    window._verifiedRegisterEmail = email;
    if (customToken) window._verifiedCustomToken = customToken;

    // Lock email input and show Verified badge
    if (emailInput) {
      emailInput.readOnly = true;
      emailInput.classList.add('border-emerald-500/50', 'text-emerald-300');
    }
    if (emailStatusBadge) {
      emailStatusBadge.classList.remove('hidden');
      emailStatusBadge.classList.add('inline-flex');
    }
    if (sendBtn) {
      sendBtn.disabled = true;
      sendBtn.innerHTML = `<span>✓ Verified</span>`;
      sendBtn.className = 'absolute right-1.5 top-1.5 px-2.5 py-1.5 bg-emerald-500/20 border border-emerald-500/40 text-emerald-400 text-[10px] font-bold rounded-lg flex items-center gap-1 cursor-default';
    }
    if (helperText) {
      helperText.innerHTML = `<span class="text-emerald-400 font-semibold">✓ Email (${email}) verify ho gaya! Ab VIP Account create karein.</span>`;
    }

    // Collapse inline OTP section to green badge
    if (inlineSection) {
      inlineSection.innerHTML = `
        <div class="p-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs font-semibold flex items-center gap-2">
          <i data-lucide="check-circle" class="w-4 h-4 text-emerald-400"></i>
          <span>✓ Email Verified! Aapka OTP sahi hai. Ab VIP Account button dabayein.</span>
        </div>
      `;
    }

    if (typeof showToast === 'function') {
      showToast('🎉 Email successfully verify ho gaya!');
    }

    // Focus password input so user can effortlessly finish signup
    const passInput = document.getElementById('regPassword');
    if (passInput) passInput.focus();

    if (verifyBtn) verifyBtn.disabled = false;
    if (verifyBtnText) verifyBtnText.textContent = 'Verify OTP & Unlock Email';
    if (window.lucide && typeof window.lucide.createIcons === 'function') lucide.createIcons();
  }

  function resendOtpFromRegisterForm() {
    sendOtpFromRegisterForm();
  }

  // ==========================================
  // SIGNUP FLOW (Unified VPS Backend & Cloud Firestore)
  // ==========================================
  async function handleSignUp({ name, email, phone, password }) {
    ensureModals();

    if (!name || name.trim().length < 2) {
      throw new Error('Kripya apna User Name / Full Name dalein.');
    }
    if (!isValidEmail(email)) {
      throw new Error('Kripya ek valid email address enter karein (e.g. name@gmail.com).');
    }
    if (!password || password.length < 6) {
      throw new Error('Password kam se kam 6 characters ka hona chahiye.');
    }

    const normEmail = email.trim().toLowerCase();
    const cleanPhone = cleanIndianPhone(phone);
    const formattedPhone = cleanPhone ? `+91${cleanPhone}` : (phone || '');

    let userProfile = null;
    let customToken = window._verifiedCustomToken || null;
    let serverRes = null;

    // 1. Strictly register through Backend Server /api/auth/signup
    try {
      serverRes = await callAuthApi('/api/auth/signup', {
        name: name.trim(),
        email: normEmail,
        password: password,
        phone: formattedPhone
      });
    } catch (apiErr) {
      if (apiErr.data && apiErr.data.locked) {
        const remaining = Number(apiErr.data.remainingWaitSeconds) || (12 * 3600);
        start12HourLockoutTimer(remaining);
      }
      throw new Error(apiErr.message || 'Signup server se connect nahi ho saka. Kripya kuch der baad try karein.');
    }

    if (!serverRes || !serverRes.success) {
      throw new Error((serverRes && serverRes.error) || 'Signup process fail ho gaya. Kripya dobara try karein.');
    }

    // Account created/exists but requires OTP verification before sign-in
    if (!serverRes.verified) {
      openOtpModal(normEmail, serverRes.expiresAt);
      if (typeof showToast === 'function') {
        showToast('✉️ ' + (serverRes.message || 'OTP aapki email par bhej diya gaya hai! Verify karke account activate karein.'));
      }
      return { success: false, requiresOtp: true, email: normEmail, uid: serverRes.uid };
    }

    customToken = serverRes.customToken || customToken;
    userProfile = serverRes.user || {
      id: serverRes.uid,
      uid: serverRes.uid,
      name: name.trim(),
      username: name.trim(),
      email: normEmail,
      phone: formattedPhone,
      whatsapp: formattedPhone,
      mobileWhatsAppSame: true,
      emailVerified: true,
      phoneVerified: Boolean(cleanPhone),
      addressCompleted: false,
      isVvip: false,
      role: 'customer',
      joinedDate: new Date().toLocaleDateString('en-IN', { dateStyle: 'medium' })
    };

    // 2. Client Firebase SDK Sign-in via Server Custom Token
    if (customToken && window.firebaseAuth && typeof window.firebaseAuth.signInWithCustomToken === 'function') {
      try {
        if (typeof window.firebaseAuth.setPersistence === 'function' && window.firebase?.auth?.Auth?.Persistence) {
          await window.firebaseAuth.setPersistence(window.firebase.auth.Auth.Persistence.LOCAL);
        }
        await window.firebaseAuth.signInWithCustomToken(customToken);
      } catch (stErr) {
        console.warn('signInWithCustomToken notice:', stErr);
      }
    }

    // 3. Save current user's own session ONLY (wipe any prior user's cached orders/address first)
    if (userProfile) {
      try {
        localStorage.removeItem('gta_orders_vault');
        localStorage.removeItem('gta_last_order_id');
        localStorage.removeItem('vicevault_user_address');
        localStorage.removeItem('vicevault_vvip_active');
        localStorage.removeItem('vicevault_registered_users');
        if (typeof window.resetCheckoutAddressForm === 'function') window.resetCheckoutAddressForm();
      } catch (e) {}
      localStorage.setItem('vicevault_current_user', JSON.stringify(userProfile));
      localStorage.setItem('vicevault_vvip_active', userProfile.isVvip ? 'true' : 'false');

      if (typeof closeAuthModal === 'function') closeAuthModal(true);
      if (typeof updateNavUserProfile === 'function') updateNavUserProfile(userProfile);
      if (typeof window.updateStoreVvipPricing === 'function') window.updateStoreVvipPricing();
      if (typeof window.renderProductPage === 'function') window.renderProductPage();
      if (typeof window.updateUserOrdersBadge === 'function') window.updateUserOrdersBadge();
      if (typeof window.syncUserOrdersFromServer === 'function') window.syncUserOrdersFromServer();
      if (typeof showToast === 'function') {
        showToast('🎉 Welcome to VICEVAULT! VIP Account create ho gaya.');
      }

      // STEP 2: OPEN DELIVERY ADDRESS ONBOARDING MODAL
      setTimeout(() => {
        if (typeof window.openUserAddressModal === 'function') {
          window.openUserAddressModal(userProfile);
        }
      }, 350);

      return { success: true, verified: true, user: userProfile };
    }

    throw new Error('Signup process fail ho gaya. Kripya dobara try karein.');
  }

  // ==========================================
  // LOGIN FLOW (Strictly Enforced Server Auth + Lockout)
  // ==========================================
  async function handleLogin({ identifier, password }) {
    ensureModals();

    if (!identifier || !password) {
      throw new Error('Email aur password dono zaroori hain.');
    }

    const normEmail = identifier.trim().toLowerCase();

    let serverRes = null;
    let customToken = null;
    let userProfile = null;

    try {
      serverRes = await callAuthApi('/api/auth/login', {
        email: normEmail,
        password: password
      });
    } catch (apiErr) {
      if (apiErr.data && apiErr.data.locked) {
        const remaining = Number(apiErr.data.remainingWaitSeconds) || (12 * 3600);
        start12HourLockoutTimer(remaining);
        throw new Error(`🔒 Account lock hai. Kripya ${formatRemainingDuration(remaining)} baad try karein.`);
      }

      if (apiErr.status === 403 && apiErr.data && apiErr.data.requiresOtp) {
        openOtpModal(normEmail, apiErr.data.expiresAt);
        if (typeof showToast === 'function') {
          showToast('✉️ ' + (apiErr.data.error || apiErr.data.message || 'Email verification ke liye OTP bheja gaya hai.'));
        }
        return { success: false, requiresOtp: true };
      }

      throw new Error(apiErr.message || 'Authentication server se connect nahi ho saka. Kripya dobara try karein.');
    }

    if (serverRes && serverRes.requiresOtp) {
      openOtpModal(normEmail, serverRes.expiresAt);
      if (typeof showToast === 'function') {
        showToast('✉️ ' + (serverRes.message || 'OTP aapki email par bheja gaya hai.'));
      }
      return { success: false, requiresOtp: true };
    }

    if (!serverRes || !serverRes.success || !serverRes.user) {
      throw new Error((serverRes && serverRes.error) || 'Login fail ho gaya.');
    }

    customToken = serverRes.customToken;
    userProfile = serverRes.user;

    if (customToken && window.firebaseAuth && typeof window.firebaseAuth.signInWithCustomToken === 'function') {
      try {
        if (typeof window.firebaseAuth.setPersistence === 'function' && window.firebase?.auth?.Auth?.Persistence) {
          await window.firebaseAuth.setPersistence(window.firebase.auth.Auth.Persistence.LOCAL);
        }
        await window.firebaseAuth.signInWithCustomToken(customToken);
      } catch (stErr) {
        console.warn('signInWithCustomToken notice:', stErr);
      }
    }

    if (userProfile) {
      try {
        localStorage.removeItem('gta_orders_vault');
        localStorage.removeItem('gta_last_order_id');
        localStorage.removeItem('vicevault_user_address');
        localStorage.removeItem('vicevault_vvip_active');
        localStorage.removeItem('vicevault_registered_users');
        if (typeof window.resetCheckoutAddressForm === 'function') window.resetCheckoutAddressForm();
      } catch (e) {}
      localStorage.setItem('vicevault_current_user', JSON.stringify(userProfile));
      localStorage.setItem('vicevault_vvip_active', userProfile.isVvip ? 'true' : 'false');

      if (typeof closeAuthModal === 'function') closeAuthModal(true);
      if (typeof updateNavUserProfile === 'function') updateNavUserProfile(userProfile);
      if (typeof window.updateStoreVvipPricing === 'function') window.updateStoreVvipPricing();
      if (typeof window.renderProductPage === 'function') window.renderProductPage();
      if (typeof window.updateUserOrdersBadge === 'function') window.updateUserOrdersBadge();
      if (typeof window.syncUserOrdersFromServer === 'function') window.syncUserOrdersFromServer();
      if (typeof showToast === 'function') {
        showToast('👋 Welcome back, ' + userProfile.name + '!');
      }

      if (!userProfile.addressCompleted && !userProfile.address && !userProfile.street) {
        setTimeout(() => {
          if (typeof window.openUserAddressModal === 'function') {
            window.openUserAddressModal(userProfile);
          }
        }, 400);
      }

      return { success: true, user: userProfile };
    }

    throw new Error('Login fail ho gaya.');
  }

  // ==========================================
  // VERIFY ENTERED OTP (Popup or Modal)
  // ==========================================
  async function verifyEnteredOtp() {
    const errEls = [
      document.getElementById('fbOtpError'),
      document.getElementById('authModalOtpError')
    ].filter(Boolean);

    const verifyBtns = [
      document.getElementById('btnFbVerifyOtp'),
      document.getElementById('btnAuthModalVerifyOtp')
    ].filter(Boolean);

    const btnTexts = [
      document.getElementById('btnFbVerifyOtpText'),
      document.getElementById('btnAuthModalVerifyOtpText')
    ].filter(Boolean);

    const otp = getEnteredOtp();
    const email = activeVerificationEmail || (document.getElementById('fbOtpTargetEmail') ? document.getElementById('fbOtpTargetEmail').textContent.trim() : '') || (document.getElementById('authModalTargetEmail') ? document.getElementById('authModalTargetEmail').textContent.trim() : '');

    if (!otp || otp.length !== 6 || !/^\d{6}$/.test(otp)) {
      errEls.forEach(el => {
        el.textContent = '❌ Kripya pura 6-digit number OTP dalein.';
        el.classList.remove('hidden');
      });
      return;
    }

    verifyBtns.forEach(b => { b.disabled = true; });
    btnTexts.forEach(t => { t.textContent = 'Verifying...'; });
    errEls.forEach(el => el.classList.add('hidden'));

    let verified = false;
    let customToken = null;
    let verifiedUser = null;
    let serverErrMessage = '';

    // Strictly verify OTP with backend server
    try {
      const data = await callAuthApi('/api/auth/verify-otp', { email, otp });
      if (data && data.success) {
        verified = true;
        customToken = data.customToken;
        verifiedUser = data.user || null;
      }
    } catch (apiErr) {
      if (apiErr.data && apiErr.data.locked) {
        const remaining = Number(apiErr.data.remainingWaitSeconds) || (12 * 3600);
        start12HourLockoutTimer(remaining);
        clearOtpBoxes();
        verifyBtns.forEach(b => { b.disabled = false; });
        btnTexts.forEach(t => { t.textContent = 'Verify & Unlock Account'; });
        return;
      }
      if (apiErr.message) serverErrMessage = apiErr.message;
    }

    if (verified) {
      clearInterval(otpCountdownInterval);
      clearInterval(resendCooldownInterval);
      window._isRegisterEmailVerified = true;

      if (customToken && window.firebaseAuth && typeof window.firebaseAuth.signInWithCustomToken === 'function') {
        try {
          if (typeof window.firebaseAuth.setPersistence === 'function' && window.firebase?.auth?.Auth?.Persistence) {
            await window.firebaseAuth.setPersistence(window.firebase.auth.Auth.Persistence.LOCAL);
          }
          await window.firebaseAuth.signInWithCustomToken(customToken);
        } catch (e) {}
      }

      if (verifiedUser) {
        try {
          localStorage.removeItem('gta_orders_vault');
          localStorage.removeItem('gta_last_order_id');
          localStorage.removeItem('vicevault_user_address');
          localStorage.removeItem('vicevault_vvip_active');
          localStorage.removeItem('vicevault_registered_users');
          if (typeof window.resetCheckoutAddressForm === 'function') window.resetCheckoutAddressForm();
        } catch (e) {}
        localStorage.setItem('vicevault_current_user', JSON.stringify(verifiedUser));
        localStorage.setItem('vicevault_vvip_active', verifiedUser.isVvip ? 'true' : 'false');
        if (typeof updateNavUserProfile === 'function') updateNavUserProfile(verifiedUser);
        if (typeof window.updateStoreVvipPricing === 'function') window.updateStoreVvipPricing();
        if (typeof window.renderProductPage === 'function') window.renderProductPage();
        if (typeof window.updateUserOrdersBadge === 'function') window.updateUserOrdersBadge();
        if (typeof window.syncUserOrdersFromServer === 'function') window.syncUserOrdersFromServer();
      }

      closeOtpModal();
      if (typeof closeAuthModal === 'function') closeAuthModal(true);
      if (typeof showToast === 'function') {
        showToast('🎉 OTP verify ho gaya! Account logged in & unlocked.');
      }

      if (verifiedUser && !verifiedUser.addressCompleted && !verifiedUser.address && !verifiedUser.street) {
        setTimeout(() => {
          if (typeof window.openUserAddressModal === 'function') {
            window.openUserAddressModal(verifiedUser);
          }
        }, 400);
      } else if (window._reopenVvipAfterAuth) {
        window._reopenVvipAfterAuth = false;
        setTimeout(() => {
          if (typeof window.openVvipModal === 'function') window.openVvipModal();
        }, 350);
      }
      return;
    }

    errEls.forEach(el => {
      el.textContent = serverErrMessage || 'Galat OTP! Kripya dobara check karein.';
      el.classList.remove('hidden');
    });
    clearOtpBoxes();
    verifyBtns.forEach(b => { b.disabled = false; });
    btnTexts.forEach(t => { t.textContent = 'Verify & Unlock Account'; });
  }

  // ==========================================
  // RESEND OTP
  // ==========================================
  async function resendOtp() {
    const email = activeVerificationEmail || (document.getElementById('fbOtpTargetEmail') ? document.getElementById('fbOtpTargetEmail').textContent.trim() : '') || (document.getElementById('authModalTargetEmail') ? document.getElementById('authModalTargetEmail').textContent.trim() : '');
    if (!email) {
      sendOtpFromRegisterForm();
      return;
    }

    startResendCooldown(60);
    try {
      const data = await callAuthApi('/api/auth/send-otp', { email });
      if (data && data.success) {
        if (data.expiresAt) startOtpExpiryCountdown(Number(data.expiresAt));
        if (typeof showToast === 'function') {
          showToast(`✉️ Naya OTP aapki email (${email}) par bhej diya gaya hai!`);
        }
        return;
      }
    } catch (e) {
      if (typeof showToast === 'function') {
        showToast('❌ ' + (e.message || 'Naya OTP bhejne mein error aaya.'));
      }
    }
  }

  async function sendOtpForEmail(email) {
    return callAuthApi('/api/auth/send-otp', { email: String(email || '').trim().toLowerCase() });
  }

  async function verifyOtpForEmail(email, otp) {
    return callAuthApi('/api/auth/verify-otp', {
      email: String(email || '').trim().toLowerCase(),
      otp: String(otp || '').trim()
    });
  }

  // ==========================================
  // SIGN OUT
  // ==========================================
  async function signOut() {
    if (window.firebaseAuth) {
      try {
        await window.firebaseAuth.signOut();
      } catch (e) {}
    }
    localStorage.removeItem('vicevault_current_user');
    if (typeof updateNavGuestProfile === 'function') updateNavGuestProfile();
    if (typeof showToast === 'function') showToast('Logged out successfully.');
    window.location.reload();
  }

  // ==========================================
  // MODAL CONTROLLERS & OTP SLOT ACTIVATION
  // ==========================================
  function openOtpModal(email, expiresAt) {
    ensureModals();
    activeVerificationEmail = email;

    const authModal = document.getElementById('authModal');
    const authOtpSection = document.getElementById('authOtpSection');

    if (authModal && authOtpSection) {
      if (typeof openAuthModal === 'function') {
        openAuthModal('otp');
      } else if (typeof switchAuthMode === 'function') {
        authModal.classList.remove('hidden', 'opacity-0', 'pointer-events-none', 'invisible');
        switchAuthMode('otp');
      }

      const targetEl = document.getElementById('authModalTargetEmail');
      if (targetEl) targetEl.textContent = email;
      const errEl = document.getElementById('authModalOtpError');
      if (errEl) errEl.classList.add('hidden');
    } else {
      const modal = document.getElementById('firebaseOtpModal');
      const target = document.getElementById('fbOtpTargetEmail');
      const err = document.getElementById('fbOtpError');

      if (target) target.textContent = email;
      if (err) err.classList.add('hidden');
      if (modal) modal.classList.remove('hidden');
    }

    clearOtpBoxes();
    startOtpExpiryCountdown(expiresAt);
  }

  function closeOtpModal() {
    const modal = document.getElementById('firebaseOtpModal');
    if (modal) modal.classList.add('hidden');
    if (otpCountdownInterval) clearInterval(otpCountdownInterval);
  }

  // ==========================================
  // PROTECTED ACTION GATE
  // ==========================================
  function isUserFullyVerified(user) {
    if (!user) {
      try {
        const raw = localStorage.getItem('vicevault_current_user');
        if (!raw) return false;
        const parsed = JSON.parse(raw);
        return parsed && parsed.emailVerified === true;
      } catch (e) {
        return false;
      }
    }
    return Boolean(user.emailVerified);
  }

  function requireFullyVerifiedUser(onVerifiedCallback) {
    const localUserRaw = localStorage.getItem('vicevault_current_user');
    let localUser = null;
    try {
      localUser = localUserRaw ? JSON.parse(localUserRaw) : null;
    } catch (e) {}

    const auth = window.firebaseAuth;
    const curUser = auth ? auth.currentUser : null;

    if (!curUser && !localUser) {
      if (typeof showToast === 'function') {
        showToast('🔒 Protected action: Kripya pehle sign in ya account banayein.');
      }
      if (typeof openAuthModal === 'function') openAuthModal('login');
      return false;
    }

    if (typeof onVerifiedCallback === 'function') {
      onVerifiedCallback(curUser || localUser);
    }
    return true;
  }

  function openVerifyGateModal(user) {
    const email = (user && user.email) || '';
    if (email) {
      openOtpModal(email);
    } else if (typeof openAuthModal === 'function') {
      openAuthModal('register');
    }
  }

  // Initialize modals on load
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', ensureModals);
  } else {
    ensureModals();
  }

  // Global window helpers for inline register form & protected APIs
  async function getFirebaseIdToken(timeoutMs = 3000) {
    const authObj = window.firebaseAuth;
    if (!authObj) return null;
    if (authObj.currentUser && typeof authObj.currentUser.getIdToken === 'function') {
      try { return await authObj.currentUser.getIdToken(); } catch (e) {}
    }
    if (typeof authObj.onAuthStateChanged !== 'function') return null;
    return await new Promise(resolve => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try { unsub(); } catch (e) {}
          resolve(null);
        }
      }, timeoutMs);
      const unsub = authObj.onAuthStateChanged(async u => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { unsub(); } catch (e) {}
        if (u && typeof u.getIdToken === 'function') {
          try { resolve(await u.getIdToken()); return; } catch (e) {}
        }
        resolve(null);
      });
    });
  }

  window.getFirebaseIdToken = getFirebaseIdToken;
  window.sendOtpFromRegisterForm = sendOtpFromRegisterForm;
  window.verifyOtpFromRegisterForm = verifyOtpFromRegisterForm;
  window.resendOtpFromRegisterForm = resendOtpFromRegisterForm;
  window.__AUTH_API_BASE__ = API_BASE;

  // Export public service API
  window.firebaseAuthService = {
    apiBase: API_BASE,
    getFirebaseIdToken,
    handleSignUp,
    handleLogin,
    signOut,
    verifyEnteredOtp,
    resendOtp,
    sendOtpFromRegisterForm,
    verifyOtpFromRegisterForm,
    resendOtpFromRegisterForm,
    sendOtpForEmail,
    verifyOtpForEmail,
    openOtpModal,
    closeOtpModal,
    openVerifyGateModal,
    isUserFullyVerified,
    requireFullyVerifiedUser,
    cleanIndianPhone,
    isValidIndianPhone,
    isValidEmail,
    setupOtpInputHandlers
  };

})();
