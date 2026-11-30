'use strict';
'require view';
'require form';
'require fs';
'require poll';
'require tools.widgets as widgets';

var statusFile = '/var/run/crossdesk-wol.json';

function readStatus() {
	return L.resolveDefault(fs.read(statusFile), '').then(function(text) {
		try { return JSON.parse(text); } catch (e) { return null; }
	});
}

function renderStatus(status) {
	if (!status)
		return E('em', {}, _('Not running'));

	var online = status.state == 'online';
	var rows = [
		E('div', {}, [
			E('strong', { 'style': 'color:' + (online ? 'green' : 'red') },
				online ? _('Online') : _('Offline')),
			status.error ? ' — ' + status.error : ''
		]),
		E('div', {}, [ _('Agent ID') + ': ', E('strong', {}, status.agent_id || '-') ])
	];
	if (status.last_at)
		rows.push(E('div', {}, _('Last request') + ': ' +
			new Date(status.last_at * 1000).toLocaleString() + ' · ' +
			(status.last_from || '-') + ' · ' + (status.last_result || '-') +
			(status.last_wake ? ' · ' + status.last_wake : '')));
	return E('div', {}, rows);
}

return view.extend({
	load: function() {
		return readStatus();
	},

	render: function(status) {
		var m, s, o;

		m = new form.Map('crossdesk-wol', _('CrossDesk Wake-on-LAN'),
			_('Wakes computers on this network when a CrossDesk client asks for it through your self-hosted CrossDesk server. Enter the agent ID and key shown here in the CrossDesk client.'));

		s = m.section(form.NamedSection, 'main', 'agent');
		s.addremove = false;

		o = s.option(form.DummyValue, '_status', _('Status'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			return E('div', { 'id': 'crossdesk-wol-status' }, renderStatus(status));
		};

		o = s.option(form.Flag, 'enabled', _('Enable'));
		o.rmempty = false;

		o = s.option(form.Value, 'server', _('Server address'),
			_('Host name or IP of the self-hosted CrossDesk server; a wss:// URL also works.'));
		o.rmempty = false;

		o = s.option(form.Value, 'port', _('Signaling port'));
		o.datatype = 'port';
		o.placeholder = '9099';

		o = s.option(form.Value, 'key', _('Wake key'),
			_('Shared secret that authorizes wake requests. It is never sent to the server.'));
		o.password = true;
		o.rmempty = false;
		o.validate = function(section, value) {
			return (value && value.length >= 8) ? true : _('Use at least 8 characters.');
		};

		o = s.option(form.Value, 'ca_file', _('Server root certificate'),
			_('Path to the PEM root certificate of a server with a self-signed certificate, for example /etc/crossdesk-wol/root.crt.'));
		o.optional = true;

		o = s.option(form.Flag, 'insecure', _('Skip certificate verification'),
			_('Wake requests stay protected by the wake key, but the server is not authenticated.'));

		o = s.option(widgets.DeviceSelect, 'interface', _('Interfaces'),
			_('Networks to broadcast magic packets on. Leave empty for all.'));
		o.multiple = true;
		o.noaliases = true;
		o.optional = true;

		o = s.option(form.DynamicList, 'allow_mac', _('Allowed MAC addresses'),
			_('Leave empty to allow any MAC address.'));
		o.datatype = 'macaddr';
		o.optional = true;

		poll.add(function() {
			return readStatus().then(function(current) {
				var node = document.getElementById('crossdesk-wol-status');
				if (node)
					L.dom.content(node, renderStatus(current));
			});
		}, 5);

		return m.render();
	}
});
