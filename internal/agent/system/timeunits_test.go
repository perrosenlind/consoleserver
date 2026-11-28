package system

import (
	"context"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const timedatectlShow = `Timezone=Europe/Stockholm
LocalRTC=no
CanNTP=yes
NTP=yes
NTPSynchronized=yes
TimeUSec=Sat 2026-11-28 10:00:00 CET
RTCTimeUSec=Sat 2026-11-28 09:00:00 CET
`

func TestTime(t *testing.T) {
	e, ch := newEnv(t)
	ch.on("timedatectl show", systest.Output(timedatectlShow))
	rec := e.do("GET", "/agent/v1/system/time", nil)
	st := decode[TimeStatus](t, rec)
	if st.Timezone != "Europe/Stockholm" || !st.CanNTP || !st.NTPEnabled || !st.NTPSynchronized || st.LocalRTC ||
		st.TimeUSec == "" || st.RTCTimeUSec == "" || !st.Now.Equal(e.clock.Now()) {
		t.Fatalf("%+v", st)
	}
	ch.on("timedatectl show", systest.Fail(1, "no dbus"))
	if rec := e.do("GET", "/agent/v1/system/time", nil); rec.Code != 503 {
		t.Fatal(rec.Code)
	}
}

func TestTimezone(t *testing.T) {
	e, ch := newEnv(t)
	ch.on("timedatectl show -p Timezone --value", systest.Output("UTC\n"))
	ch.on("timedatectl list-timezones", systest.Output("Africa/Abidjan\nEurope/Stockholm\nUTC\nbad zone\n"))
	info := decode[TimezoneInfo](t, e.do("GET", "/agent/v1/system/timezone", nil))
	if info.Timezone != "UTC" || strings.Join(info.Timezones, ",") != "Africa/Abidjan,Europe/Stockholm,UTC" {
		t.Fatalf("%+v", info)
	}
	if info := decode[TimezoneInfo](t, e.do("GET", "/agent/v1/system/timezone?list=0", nil)); info.Timezones != nil {
		t.Fatal("list=0")
	}
	rec := e.do("PUT", "/agent/v1/system/timezone", map[string]string{"timezone": "Europe/Stockholm"})
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	e.requireLine("timedatectl set-timezone Europe/Stockholm")
	for _, tz := range []string{"Mars/Olympus", "../etc", ""} {
		if rec := e.do("PUT", "/agent/v1/system/timezone", map[string]string{"timezone": tz}); rec.Code != 400 {
			t.Fatal(tz, rec.Code)
		}
	}
	if rec := e.do("PUT", "/agent/v1/system/timezone", "{"); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
	ch.on("timedatectl set-timezone", systest.Fail(1, "x"))
	_, err := e.svc.SetTimezone(context.Background(), "UTC")
	wantCode(t, err, contracts.ErrUnavailable)
	ch.on("timedatectl list-timezones", systest.Fail(1, "x"))
	_, err = e.svc.SetTimezone(context.Background(), "UTC")
	wantCode(t, err, contracts.ErrUnavailable)
	_, err = e.svc.Timezone(context.Background(), true)
	wantCode(t, err, contracts.ErrUnavailable)
	ch.on("timedatectl show -p Timezone --value", systest.Fail(1, "x"))
	_, err = e.svc.Timezone(context.Background(), false)
	wantCode(t, err, contracts.ErrUnavailable)
}

const systemctlShowUnits = `Id=csd-agent.service
LoadState=loaded
ActiveState=active
SubState=running
UnitFileState=enabled
Result=success
NRestarts=2
MainPID=812
ActiveEnterTimestamp=Sat 2026-11-28 08:00:00 UTC

Id=dnsmasq.service
LoadState=masked
ActiveState=inactive
SubState=dead
UnitFileState=masked
Result=success
NRestarts=0
MainPID=0
ActiveEnterTimestamp=

Id=chrony.service
LoadState=loaded
ActiveState=active
SubState=running
NRestarts=0
MainPID=400

`

func TestServices(t *testing.T) {
	e, ch := newEnv(t)
	ch.on("systemctl list-units", systest.Output("csd-update-ab12.service loaded active exited csd upgrade\n● csd-app.service loaded failed failed x\nbad name here\n\n"))
	ch.on("systemctl show --no-pager -p Id", systest.Output(systemctlShowUnits))
	rec := e.do("GET", "/agent/v1/system/services", nil)
	resp := decode[struct {
		Items []UnitStatus `json:"items"`
	}](t, rec)
	if len(resp.Items) != 3 {
		t.Fatalf("%+v", resp)
	}
	a := resp.Items[0]
	if a.Name != "csd-agent.service" || a.Restarts != 2 || a.MainPID != 812 || !a.Restartable || a.Since == "" || a.UnitFileState != "enabled" {
		t.Fatalf("%+v", a)
	}
	if d := resp.Items[1]; d.Restartable || !strings.Contains(d.Note, "masked") {
		t.Fatalf("%+v", d)
	}
	e.requireLine("systemctl list-units --all --plain --no-legend --no-pager csd* dnsmasq* hostapd* chrony*")
	e.requireLine("systemctl show --no-pager -p Id -p LoadState -p ActiveState -p SubState -p UnitFileState -p Result -p NRestarts -p MainPID -p ActiveEnterTimestamp " +
		"csd.target csd-agent.service csd-broker.service csd-app.service csd-recovery.service chrony.service dnsmasq.service hostapd.service csd-update-ab12.service")
	ch.on("systemctl show --no-pager -p Id", systest.Output(""))
	if items, err := e.svc.Services(context.Background()); err != nil || items == nil || len(items) != 0 {
		t.Fatal(items, err)
	}
	ch.on("systemctl show --no-pager -p Id", systest.Fail(1, "x"))
	if rec := e.do("GET", "/agent/v1/system/services", nil); rec.Code != 503 {
		t.Fatal(rec.Code)
	}
}

func TestParseSystemctlShowBound(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxUnits+3; i++ {
		b.WriteString("Id=u.service\n\n")
	}
	if n := len(ParseSystemctlShow([]byte(b.String()))); n != MaxUnits {
		t.Fatal(n)
	}
}

func TestRestartUnit(t *testing.T) {
	e, ch := newEnv(t)
	if rec := e.do("POST", "/agent/v1/system/services/csd-broker/restart", nil); rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	e.requireLine("systemctl restart csd-broker.service")
	if rec := e.do("POST", "/agent/v1/system/services/csd-agent.service/restart", nil); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	e.requireLine("systemctl --no-block restart csd-agent.service")
	for _, u := range []string{"sshd", "dnsmasq.service", "csd.target"} {
		if rec := e.do("POST", "/agent/v1/system/services/"+u+"/restart", nil); rec.Code != 400 {
			t.Fatal(u, rec.Code)
		}
	}
	ch.on("systemctl restart", systest.Fail(1, "x"))
	wantCode(t, e.svc.RestartUnit(context.Background(), "csd-app"), contracts.ErrUnavailable)
}
