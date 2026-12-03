package sast

import "testing"

func TestJSRemoteResponseXSS(t *testing.T) {
	files := map[string]string{
		"page.js": `var Page = {
    load: function() {
        const self = this;
        const $status = $('#s');
        $.ajax({
            url: '/x',
            success: function(response) {
                $status.html('<b>' + response.message + '</b>');
                self.fill(response.items);
                $status.text(response.message);
            },
            error: function(xhr) {
                let message = 'failed';
                if (xhr.responseJSON) {
                    message = xhr.responseJSON.error;
                }
                $status.find('.m').html('<i>' + message + '</i>');
            }
        });
        fetch('/y').then(r => r.json()).then(data => {
            document.getElementById('z').innerHTML = data.body;
        });
        $.get('/w', function(html) { $('#w').append(html); });
        $.post('/v', function(data) { window.location = data.url; });
    },
    fill: function(items) {
        $('#sel').append('<option>' + items[0].name + '</option>');
    },
    notRemote: function(response) {
        $('#q').html(response);
        const form = new FormData();
        form.append('k', response);
        [1, 2].forEach(function(response) { $('#r').html('<i>' + response + '</i>'); });
        other.then(function(v) { $('#t').html(v); });
    }
};
`,
	}
	hotspotsEqual(t, scanFindings(t, files, "js-dom-xss"), []string{
		"page.js:17 js-dom-xss HIGH",
		"page.js:21 js-dom-xss-innerhtml HIGH",
		"page.js:23 js-dom-xss HIGH",
		"page.js:27 js-dom-xss HIGH",
		"page.js:8 js-dom-xss HIGH",
	})
}

func TestJSRemoteResponseOnlyForHTMLSinks(t *testing.T) {
	files := map[string]string{
		"worker.js": "const { exec } = require('child_process');\n" +
			"axios.get(u).then(function(res) { exec('run ' + res.data.cmd); });\n",
	}
	if got := scanFindings(t, files, "js-command-injection"); len(got) != 0 {
		t.Errorf("an API reply isn't request input for server rules, got %v", got)
	}
}
