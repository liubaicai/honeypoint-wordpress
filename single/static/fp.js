/*
 * honeypoint fp.js — browser / device fingerprint collector
 *
 * Self-contained (no CDN): everything is computed in-page and POSTed to
 * /__fp/report as one JSON object. The server side (collector.py) wraps it
 * with the network-level fields (remote_addr, UA, time) and ships it to
 * syslog, so the SIEM gets network identity + device identity together.
 *
 * A stable SHA-256 "visitor_id" is derived from the most stable components
 * so the same browser can be tracked across cookies/cache clears.
 */
(function () {
  "use strict";
  if (window.__honeypointLoaded) return;
  window.__honeypointLoaded = true;

  var ENDPOINT = "/__fp/report";

  // ---- tiny helpers -------------------------------------------------------
  function hash(str) {
    // SHA-256 via SubtleCrypto, hex
    if (window.crypto && crypto.subtle && window.TextEncoder) {
      return crypto.subtle.digest("SHA-256", new TextEncoder().encode(str)).then(function (buf) {
        return Array.prototype.map.call(new Uint8Array(buf), function (b) {
          return ("0" + b.toString(16)).slice(-2);
        }).join("");
      });
    }
    return Promise.resolve("no-sha256:" + simpleHash(str));
  }
  function simpleHash(str) {
    var h = 0;
    for (var i = 0; i < str.length; i++) h = ((h << 5) - h + str.charCodeAt(i)) | 0;
    return (h >>> 0).toString(16);
  }
  function safe(fn, dflt) {
    try { return fn(); } catch (e) { return dflt; }
  }
  function safeAsync(fn, dflt) {
    try { return Promise.resolve(fn()); } catch (e) { return Promise.resolve(dflt); }
  }
  function pick(obj, keys) {
    var out = {};
    keys.forEach(function (k) { if (obj[k] !== undefined) out[k] = obj[k]; });
    return out;
  }

  // ---- components -----------------------------------------------------------
  function screenInfo() {
    var s = window.screen;
    return {
      width: s.width, height: s.height,
      availWidth: s.availWidth, availHeight: s.availHeight,
      colorDepth: s.colorDepth, pixelDepth: s.pixelDepth,
      devicePixelRatio: window.devicePixelRatio,
      innerWidth: window.innerWidth, innerHeight: window.innerHeight,
      outerWidth: window.outerWidth, outerHeight: window.outerHeight,
      orientation: safe(function () { return screen.orientation && screen.orientation.type; }),
      touchSupport: ("ontouchstart" in window) || navigator.maxTouchPoints > 0,
      maxTouchPoints: navigator.maxTouchPoints || 0
    };
  }
  function navigatorInfo() {
    var n = navigator;
    var out = {
      userAgent: n.userAgent,
      platform: n.platform,
      language: n.language,
      languages: n.languages ? Array.prototype.slice.call(n.languages) : [],
      hardwareConcurrency: n.hardwareConcurrency,
      deviceMemory: n.deviceMemory,           // Chrome only, approx. GB
      cookieEnabled: n.cookieEnabled,
      doNotTrack: n.doNotTrack,
      webdriver: n.webdriver,                 // true for Selenium/Puppeteer (older)
      vendor: n.vendor,
      appVersion: n.appVersion,
      oscpu: n.oscpu,
      productSub: n.productSub,
      maxTouchPoints: n.maxTouchPoints
    };
    // user agent data (Chrome/Edge): brands, mobile, platform
    if (n.userAgentData) {
      out.uaData = {
        brands: safe(function () { return n.userAgentData.brands; }),
        mobile: safe(function () { return n.userAgentData.mobile; }),
        platform: safe(function () { return n.userAgentData.platform; })
      };
    }
    return out;
  }
  function timezoneInfo() {
    var d = new Date();
    var off = -d.getTimezoneOffset();
    return {
      timezone: Intl && Intl.DateTimeFormat ? safe(function () { return Intl.DateTimeFormat().resolvedOptions().timeZone; }) : undefined,
      offsetMinutes: off,
      offsetStr: (off >= 0 ? "+" : "-") + ("0" + Math.floor(Math.abs(off) / 60)).slice(-2) + ":" + ("0" + (Math.abs(off) % 60)).slice(-2),
      dst: isDst(d)
    };
  }
  function isDst(d) {
    var jan = new Date(d.getFullYear(), 0, 1), jul = new Date(d.getFullYear(), 6, 1);
    return Math.max(jan.getTimezoneOffset(), jul.getTimezoneOffset()) !== d.getTimezoneOffset();
  }
  function pluginsInfo() {
    var out = { mimeTypes: [] };
    if (navigator.plugins) {
      out.plugins = Array.prototype.map.call(navigator.plugins, function (p) { return p.name; });
    }
    if (navigator.mimeTypes) {
      out.mimeTypes = Array.prototype.map.call(navigator.mimeTypes, function (m) { return m.type; });
    }
    return out;
  }
  function canvasFp() {
    return safe(function () {
      var c = document.createElement("canvas");
      c.width = 400; c.height = 60;
      var ctx = c.getContext("2d");
      // mixed drawing ops: text with fallback fonts, gradients, shapes
      ctx.textBaseline = "top";
      ctx.font = "15px 'Arial'";
      ctx.fillStyle = "#f60";
      ctx.fillRect(10, 5, 100, 30);
      ctx.fillStyle = "#069";
      ctx.font = "11px 'Arial'";
      ctx.fillText("Cwm fjordbank 😃 grep", 15, 15);
      ctx.fillStyle = "rgba(102, 204, 0, 0.7)";
      ctx.fillRect(120, 5, 90, 30);
      ctx.font = "14px 'Helvetica Neue', Arial";
      ctx.fillText("honeypoint 你好 \u263A", 130, 15);
      ctx.strokeStyle = "rgb(120,186,88)";
      ctx.arc(50, 50, 20, 0, Math.PI * 2);
      ctx.stroke();
      ctx.globalCompositeOperation = "multiply";
      ctx.fillStyle = "rgb(255,0,255)";
      ctx.beginPath(); ctx.arc(90, 50, 20, 0, Math.PI * 2); ctx.fill();
      ctx.fillStyle = "rgb(0,255,255)";
      ctx.beginPath(); ctx.arc(110, 50, 20, 0, Math.PI * 2); ctx.fill();
      ctx.globalCompositeOperation = "destination-over";
      ctx.fillStyle = "rgb(0,0,255)";
      ctx.fillRect(0, 0, 400, 60);
      return c.toDataURL();
    }, "canvas-error");
  }
  function webglFp() {
    return safe(function () {
      var c = document.createElement("canvas");
      var gl = c.getContext("webgl2") || c.getContext("webgl") || c.getContext("experimental-webgl");
      if (!gl) return "no-webgl";
      var dbg = gl.getExtension("WEBGL_debug_renderer_info");
      var out = {
        vendor: gl.getParameter(gl.VENDOR),
        renderer: gl.getParameter(gl.RENDERER),
        unmaskedVendor: dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : null,
        unmaskedRenderer: dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : null,
        version: gl.getParameter(gl.VERSION),
        shadingLanguageVersion: gl.getParameter(gl.SHADING_LANGUAGE_VERSION),
        maxTextureSize: gl.getParameter(gl.MAX_TEXTURE_SIZE),
        maxRenderbufferSize: gl.getParameter(gl.MAX_RENDERBUFFER_SIZE),
        maxViewportDims: Array.from ? Array.from(gl.getParameter(gl.MAX_VIEWPORT_DIMS)) : null,
        extensions: gl.getSupportedExtensions(),
        webgl2: (typeof WebGL2RenderingContext !== "undefined") && gl instanceof WebGL2RenderingContext
      };
      // hash of a small rendered image to detect GPU-level differences
      try {
        var vs = "attribute vec2 p;void main(){gl_Position=vec4(p,0.,1.);}";
        var fs = "precision mediump float;void main(){gl_FragColor=vec4(gl_FragCoord.x/64.,gl_FragCoord.y/64.,0.5,1.);}";
        function sh(type, src) { var s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s); return s; }
        var prog = gl.createProgram();
        gl.attachShader(prog, sh(gl.VERTEX_SHADER, vs));
        gl.attachShader(prog, sh(gl.FRAGMENT_SHADER, fs));
        gl.linkProgram(prog); gl.useProgram(prog);
        var buf = gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER, buf);
        gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
        var loc = gl.getAttribLocation(prog, "p");
        gl.enableVertexAttribArray(loc);
        gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
        gl.viewport(0, 0, 32, 32);
        gl.clearColor(0, 0, 0, 1); gl.clear(gl.COLOR_BUFFER_BIT);
        gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
        var px = new Uint8Array(32 * 32 * 4);
        gl.readPixels(0, 0, 32, 32, gl.RGBA, gl.UNSIGNED_BYTE, px);
        var s = "";
        for (var i = 0; i < px.length; i += 16) s += px[i] + ",";
        out.imageHash = simpleHash(s);
        out.imageSample = s.slice(0, 96);
      } catch (e) { out.imageHash = "err"; }
      return out;
    }, "webgl-error");
  }
  function audioFp() {
    return safe(function () {
      var Ctx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (!Ctx) return "no-audio";
      var ctx = new Ctx(1, 5000, 44100);
      var osc = ctx.createOscillator();
      osc.type = "triangle";
      osc.frequency.setValueAtTime(10000, ctx.currentTime);
      var comp = ctx.createDynamicsCompressor();
      ["threshold", "knee", "ratio", "attack", "release"].forEach(function (k, i) {
        comp[k].setValueAtTime([-50, 40, 12, 0, 0.25][i], ctx.currentTime);
      });
      osc.connect(comp); comp.connect(ctx.destination);
      osc.start(0);
      return ctx.startRendering().then(function (buf) {
        var d = buf.getChannelData(0);
        var s = 0;
        for (var i = 4500; i < 5000; i++) s += Math.abs(d[i]);
        return { sum4500: s.toFixed(6) };
      });
    }, "audio-error");
  }
  function fontsFp() {
    return safe(function () {
      var base = ["monospace", "serif", "sans-serif"];
      var fonts = [
        "Arial", "Arial Black", "Arial Narrow", "Arial Rounded MT Bold", "Avant Garde", "Baskerville",
        "Big Caslon", "Bodoni 72", "Bodoni MT", "Book Antiqua", "Bookman Old Style", "Bradley Hand",
        "Brush Script MT", "Calibri", "Calibri Light", "Cambria", "Cambria Math", "Candara", "Century",
        "Century Gothic", "Century Schoolbook", "Comic Sans MS", "Consolas", "Constantia", "Cooper Black",
        "Courier", "Courier New", "Didot", "Franklin Gothic Medium", "Futura", "Garamond", "Geneva",
        "Georgia", "Gill Sans", "Gill Sans MT", "Helvetica", "Helvetica Neue", "Hoefler Text", "Impact",
        "Lucida Bright", "Lucida Console", "Lucida Grande", "Lucida Sans", "Lucida Sans Typewriter",
        "Lucida Sans Unicode", "Menlo", "Microsoft Sans Serif", "Monaco", "Monotype Corsiva", "MS Gothic",
        "MS PGothic", "MS Sans Serif", "MS Serif", "Optima", "Palatino", "Palatino Linotype", "Papyrus",
        "Perpetua", "PingFang SC", "Rockwell", "Rockwell Extra Bold", "Savoye LET", "Segoe UI",
        "Segoe UI Symbol", "SimSun", "SimHei", "Songti SC", "STHeiti", "Tahoma", "Times", "Times New Roman",
        "Trebuchet MS", "Ubuntu", "Verdana", "Wingdings", "Wingdings 2", "Zapfino",
        // CJK
        "Microsoft YaHei", "Hiragino Sans GB", "Source Han Sans SC", "Noto Sans CJK SC", "Noto Sans SC",
        "WenQuanYi Micro Hei", "Droid Sans Fallback", "Arial Unicode MS", "Heiti SC", "STSong", "STKaiti", "STFangsong"
      ];
      var span = document.createElement("span");
      span.style.cssText = "position:absolute;left:-9999px;font-size:72px;";
      document.body.appendChild(span);
      var detected = [];
      base.forEach(function (bf) {
        span.style.fontFamily = "'" + bf + "'";
        var defaultW = span.offsetWidth, defaultH = span.offsetHeight;
        fonts.forEach(function (f) {
          span.style.fontFamily = "'" + f + "','" + bf + "'";
          if (span.offsetWidth !== defaultW || span.offsetHeight !== defaultH) detected.push(f);
        });
      });
      document.body.removeChild(span);
      return Array.from(new Set(detected));
    }, "font-error");
  }
  function mediaDevices() {
    return safeAsync(function () {
      if (!navigator.mediaDevices || !navigator.mediaDevices.enumerateDevices) return [];
      return navigator.mediaDevices.enumerateDevices().then(function (l) {
        return l.map(function (d) { return { kind: d.kind, label: d.label || null, deviceId: d.deviceId || null }; });
      });
    }, []);
  }
  function networkInfo() {
    return safe(function () {
      var c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
      return c ? pick(c, ["effectiveType", "downlink", "rtt", "saveData", "type"]) : null;
    }, null);
  }
  function batteryInfo() {
    return safeAsync(function () {
      if (!navigator.getBattery) return null;
      return navigator.getBattery().then(function (b) {
        return { charging: b.charging, level: b.level, chargingTime: b.chargingTime, dischargingTime: b.dischargingTime };
      });
    }, null);
  }
  function storageInfo() {
    return safe(function () {
      var ls = false, ss = false, idb = false;
      try { localStorage.setItem("__hp", "1"); localStorage.removeItem("__hp"); ls = true; } catch (e) {}
      try { sessionStorage.setItem("__hp", "1"); sessionStorage.removeItem("__hp"); ss = true; } catch (e) {}
      try { idb = !!window.indexedDB; } catch (e) {}
      var out = { localStorage: ls, sessionStorage: ss, indexedDB: idb, openDatabase: !!window.openDatabase };
      try {
        out.timezoneResolved = Intl.DateTimeFormat().resolvedOptions().timeZone;
      } catch (e) {}
      return out;
    }, {});
  }
  function clientHints() {
    return safeAsync(function () {
      var uad = navigator.userAgentData;
      if (!uad || !uad.getHighEntropyValues) return null;
      return uad.getHighEntropyValues([
        "architecture", "bitness", "model", "platformVersion", "fullVersionList",
        "uaFullVersion", "wow64", "formFactors"
      ]);
    }, null);
  }
  function webrtcIps() {
    return safeAsync(function () {
      // Leak detection: many privacy tools block this, so presence/absence is itself a signal.
      if (!window.RTCPeerConnection) return { ips: [], blocked: true };
      return new Promise(function (resolve) {
        var ips = {};
        var pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
        pc.createDataChannel("hp");
        var timer = setTimeout(function () { try { pc.close(); } catch (e) {} resolve({ ips: Object.keys(ips), blocked: false }); }, 1500);
        pc.onicecandidate = function (ev) {
          if (!ev.candidate) { clearTimeout(timer); resolve({ ips: Object.keys(ips), blocked: false }); return; }
          var m = /candidate:.+ (\d+\.\d+\.\d+\.\d+) /.exec(ev.candidate.candidate);
          if (m) ips[m[1]] = 1;
        };
        pc.createOffer().then(function (o) { return pc.setLocalDescription(o); }).catch(function () { clearTimeout(timer); resolve({ ips: Object.keys(ips), blocked: false }); });
      });
    }, { ips: [], blocked: false });
  }

  // ---- collect & send ---------------------------------------------------
  function collect() {
    var nav = navigatorInfo();
    var result = {
      v: 1,
      page: { url: location.href, referrer: document.referrer, title: document.title },
      screen: screenInfo(),
      navigator: nav,
      tz: timezoneInfo(),
      plugins: pluginsInfo(),
      canvas: canvasFp(),
      webgl: webglFp(),
      fonts: fontsFp(),
      storage: storageInfo(),
      network: networkInfo()
    };
    var asyncParts = {
      audio: audioFp(),
      mediaDevices: mediaDevices(),
      battery: batteryInfo(),
      clientHints: clientHints(),
      webrtc: webrtcIps()
    };

    return Promise.all([
      asyncParts.audio, asyncParts.mediaDevices, asyncParts.battery, asyncParts.clientHints, asyncParts.webrtc
    ]).then(function (arr) {
      result.audio = arr[0];
      result.mediaDevices = arr[1];
      result.battery = arr[2];
      result.clientHints = arr[3];
      result.webrtc = arr[4];
      // stable id: canvas + webgl + fonts + audio + tz + languages + screen + UA-CH
      var stable = JSON.stringify({
        c: result.canvas, w: result.webgl && result.webgl.unmaskedRenderer, f: result.fonts,
        a: result.audio, t: result.tz.timezone, l: nav.languages, s: [result.screen.width, result.screen.height, result.screen.colorDepth],
        h: result.clientHints ? pick(result.clientHints, ["architecture", "model", "platformVersion", "bitness"]) : null,
        p: nav.platform
      });
      return hash(stable).then(function (id) {
        result.visitor_id = id;
        return result;
      });
    });
  }

  function send(payload) {
    var body = JSON.stringify(payload);
    return fetch(ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: body,
      keepalive: true,
      credentials: "same-origin"
    }).catch(function () { /* silent */ });
  }

  function start() {
    collect().then(send).catch(function (e) {
      // still report what we can
      send({ v: 1, error: String(e && e.message || e), page: location.href });
    });
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
