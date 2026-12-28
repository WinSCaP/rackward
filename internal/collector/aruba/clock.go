package aruba

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// clock is the cluster's time zone as its config gives it. Log times are in
// it. The zone's name is free text, so the offsets are what counts.
type clock struct {
	offset     time.Duration
	summer     bool
	start, end change
}

// change is a yearly clock change: "last sunday march 02:00".
type change struct {
	week  int // 1-5, -1 = last
	day   time.Weekday
	month time.Month
	at    time.Duration
}

// clockLines are the config's lines parseClock reads.
func clockLines(config string) string {
	var out strings.Builder
	for _, l := range strings.Split(config, "\n") {
		if strings.HasPrefix(l, "clock ") {
			out.WriteString(l + "\n")
		}
	}
	return out.String()
}

// parseClock reads "clock timezone Amsterdam 01 00" and "clock summer-time
// CEST recurring last sunday march 02:00 last sunday october 03:00". Without
// them the clock runs in UTC.
func parseClock(text string) (clock, error) {
	var c clock
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(strings.ToLower(l))
		if len(f) < 2 {
			continue
		}
		bad := fmt.Errorf("%q not understood", strings.TrimSpace(l))
		switch f[1] {
		case "timezone": // the name can have spaces: the last two words count
			if len(f) < 4 {
				return c, bad
			}
			h, err := strconv.Atoi(f[len(f)-2])
			m, err2 := strconv.Atoi(f[len(f)-1])
			if err != nil || err2 != nil {
				return c, bad
			}
			if strings.HasPrefix(f[len(f)-2], "-") && m > 0 {
				m = -m
			}
			c.offset = time.Duration(h)*time.Hour + time.Duration(m)*time.Minute
		case "summer-time":
			i := slices.Index(f, "recurring")
			if i < 0 || len(f) != i+9 {
				return c, bad
			}
			var ok, ok2 bool
			c.start, ok = parseChange(f[i+1 : i+5])
			c.end, ok2 = parseChange(f[i+5 : i+9])
			if !ok || !ok2 {
				return c, bad
			}
			c.summer = true
		}
	}
	return c, nil
}

func parseChange(f []string) (change, bool) {
	weeks := map[string]int{"first": 1, "second": 2, "third": 3, "fourth": 4, "last": -1}
	x := change{week: weeks[f[0]], day: -1}
	if x.week == 0 {
		if n, err := strconv.Atoi(f[0]); err == nil && n >= 1 && n <= 5 {
			x.week = n
		}
	}
	for d := time.Sunday; d <= time.Saturday; d++ {
		if strings.EqualFold(d.String(), f[1]) {
			x.day = d
		}
	}
	for m := time.January; m <= time.December; m++ {
		if strings.EqualFold(m.String(), f[2]) {
			x.month = m
		}
	}
	hour, minute, _ := strings.Cut(f[3], ":")
	h, err := strconv.Atoi(hour)
	m := 0
	if minute != "" {
		var err2 error
		if m, err2 = strconv.Atoi(minute); err2 != nil {
			return x, false
		}
	}
	x.at = time.Duration(h)*time.Hour + time.Duration(m)*time.Minute
	return x, err == nil && x.week != 0 && x.day >= 0 && x.month > 0
}

// in is the change in one year, on the clock on the wall (kept as if UTC).
func (x change) in(year int) time.Time {
	if x.week > 0 {
		first := time.Date(year, x.month, 1, 0, 0, 0, 0, time.UTC)
		day := first.AddDate(0, 0, (int(x.day)-int(first.Weekday())+7)%7+7*(x.week-1))
		if day.Month() == x.month {
			return day.Add(x.at)
		}
	}
	last := time.Date(year, x.month+1, 0, 0, 0, 0, 0, time.UTC)
	return last.AddDate(0, 0, -((int(last.Weekday()) - int(x.day) + 7) % 7)).Add(x.at)
}

// utc turns a time on the wall into the real one. In the hour that comes
// twice in autumn, summer time is assumed.
func (c clock) utc(wall time.Time) time.Time {
	off := c.offset
	if c.summer {
		start, end := c.start.in(wall.Year()), c.end.in(wall.Year())
		in := !wall.Before(start) && wall.Before(end)
		if end.Before(start) { // south of the equator
			in = !wall.Before(start) || wall.Before(end)
		}
		if in {
			off += time.Hour
		}
	}
	return wall.Add(-off)
}

// time reads a log line's "Dec 28 20:17:20", which has no year, against the
// time it was read.
func (c clock) time(s string, now time.Time) (time.Time, bool) {
	year := now.Add(c.offset).Year()
	// The year goes in before parsing: Feb 29 exists only in some.
	for _, y := range []int{year, year - 1} {
		t, err := time.Parse("2006 Jan _2 15:04:05", strconv.Itoa(y)+" "+s)
		if err != nil {
			continue
		}
		if t = c.utc(t); !t.After(now.Add(24 * time.Hour)) {
			return t, true
		}
	}
	return time.Time{}, false
}
