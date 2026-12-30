/* Turns the login form into the 2FA step and draws the setup QR code. */
document.addEventListener('DOMContentLoaded', function () {
	['user_login', 'user_pass'].forEach(function (id) {
		var field = document.getElementById(id);
		if (field) {
			field.removeAttribute('required');
			if (field.parentNode.tagName === 'P') {
				field.parentNode.style.display = 'none';
			}
		}
	});

	var box = document.getElementById('modus-2fa-qr');
	if (box && window.qrcode) {
		var qr = window.qrcode(0, 'M');
		qr.addData(box.getAttribute('data-uri'));
		qr.make();
		box.innerHTML = qr.createSvgTag({ cellSize: 4, margin: 16, scalable: true });
	}

	var code = document.getElementById('modus_2fa_code');
	if (code) {
		code.focus();
	}
});
