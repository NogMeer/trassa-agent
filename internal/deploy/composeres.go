// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
	"github.com/NogMeer/trassa-agent/internal/fsutil"
)

// Ресурсы compose из Git (deploy.compose.v2, решение E17-compose-from-git): тома и сети с явным name и папки
// сервера готовит агент до up — так, как их получил бы человек, поднимая тот же файл руками, но без молчаливого
// захвата чужих данных.

// LabelShared — сеть с явным name, созданная агентом: общая для стеков сервера, с приложением не удаляется.
const LabelShared = "trassa.shared"

func notFound(err error) bool { return err != nil && strings.Contains(err.Error(), "HTTP 404") }

// adopted — чужой контейнер, остановленный ради перенятого тома: при неудачном выкате возвращается как был.
type adopted struct {
	id, policy string
	retries    int
	running    bool
}

// composeVolumes — тома с явным name: нет — создаст compose (с меткой приложения); свой — как есть; другого
// приложения Trassa — отказ; не от Trassa — только из adopt (external), иначе список для подтверждения.
// Возвращает external и контейнеры не этого приложения, которые используют перенимаемые тома.
func (e *Env) composeVolumes(ctx context.Context, app string, names []string, adopt map[string]bool) (map[string]bool, []dockerContainer, []*agentv1.ExistingVolume, error) {
	external := map[string]bool{}
	var users []dockerContainer
	var found []*agentv1.ExistingVolume
	for _, n := range names {
		var v struct {
			Labels map[string]string `json:"Labels"`
		}
		err := e.dockerJSON(ctx, http.MethodGet, "/volumes/"+url.PathEscape(n), nil, &v)
		if notFound(err) {
			continue
		}
		if err != nil {
			return nil, nil, nil, err
		}
		switch owner := v.Labels[LabelApp]; {
		case owner == app:
			continue
		case owner != "":
			return nil, nil, nil, forbidden("том %s принадлежит другому приложению Trassa", n)
		}
		cs, err := e.volumeUsers(ctx, app, n)
		if err != nil {
			return nil, nil, nil, err
		}
		if adopt[n] {
			external[n] = true
			users = append(users, cs...)
			continue
		}
		ev := &agentv1.ExistingVolume{Name: n, SizeBytes: -1}
		for _, c := range cs {
			ev.Containers = append(ev.Containers, containerName(c))
		}
		found = append(found, ev)
	}
	if len(found) > 0 {
		sizes := e.volumeSizes(ctx)
		for _, f := range found {
			if sz, ok := sizes[f.Name]; ok {
				f.SizeBytes = sz
			}
		}
	}
	return external, users, found, nil
}

func containerName(c dockerContainer) string {
	if len(c.Names) > 0 {
		return strings.TrimPrefix(c.Names[0], "/")
	}
	return shortID(c.ID)
}

// volumeUsers — контейнеры не этого приложения с томом n (любого состояния).
func (e *Env) volumeUsers(ctx context.Context, app, n string) ([]dockerContainer, error) {
	f, _ := json.Marshal(map[string][]string{"volume": {n}})
	var cs []dockerContainer
	if err := e.dockerJSON(ctx, http.MethodGet, "/containers/json?all=1&filters="+url.QueryEscape(string(f)), nil, &cs); err != nil {
		return nil, err
	}
	out := cs[:0]
	for _, c := range cs {
		if c.Labels[LabelApp] != app {
			out = append(out, c)
		}
	}
	return out, nil
}

// volumeSizes — размеры томов из /system/df; при ошибке — пусто (размер в подтверждении «неизвестен»).
func (e *Env) volumeSizes(ctx context.Context) map[string]int64 {
	var df struct {
		Volumes []struct {
			Name      string `json:"Name"`
			UsageData struct {
				Size int64 `json:"Size"`
			} `json:"UsageData"`
		} `json:"Volumes"`
	}
	out := map[string]int64{}
	if err := e.dockerJSON(ctx, http.MethodGet, "/system/df?type=volume", nil, &df); err != nil {
		return out
	}
	for _, v := range df.Volumes {
		if v.UsageData.Size >= 0 {
			out[v.Name] = v.UsageData.Size
		}
	}
	return out
}

// stopUsers — чужие контейнеры перенимаемых томов: политика перезапуска «no» (иначе перезапуск Docker поднял бы их
// на тех же данных рядом с новыми) и остановка. Возвращает, как вернуть.
func (e *Env) stopUsers(ctx context.Context, cs []dockerContainer) ([]adopted, error) {
	seen := map[string]bool{}
	var out []adopted
	for _, c := range cs {
		if seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		var info struct {
			HostConfig struct {
				RestartPolicy struct {
					Name              string `json:"Name"`
					MaximumRetryCount int    `json:"MaximumRetryCount"`
				} `json:"RestartPolicy"`
			} `json:"HostConfig"`
		}
		if err := e.dockerJSON(ctx, http.MethodGet, "/containers/"+url.PathEscape(c.ID)+"/json", nil, &info); err != nil {
			return out, err
		}
		a := adopted{id: c.ID, policy: info.HostConfig.RestartPolicy.Name, retries: info.HostConfig.RestartPolicy.MaximumRetryCount,
			running: c.State == "running" || c.State == "restarting"}
		if err := e.restartPolicy(ctx, c.ID, "no", 0); err != nil {
			return out, err
		}
		out = append(out, a)
		if a.running {
			if err := e.dockerJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(c.ID)+"/stop?t=30", nil, nil); err != nil &&
				!strings.Contains(err.Error(), "HTTP 304") {
				return out, err
			}
		}
	}
	return out, nil
}

func (e *Env) restartPolicy(ctx context.Context, id, name string, retries int) error {
	rp := map[string]any{"Name": name}
	if name == "on-failure" {
		rp["MaximumRetryCount"] = retries
	}
	b, _ := json.Marshal(map[string]any{"RestartPolicy": rp})
	return e.dockerJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/update", bytes.NewReader(b), nil)
}

// startUsers — вернуть остановленные чужие контейнеры (выкат не удался): политика и запуск.
func (e *Env) startUsers(ctx context.Context, as []adopted) {
	for _, a := range as {
		_ = e.restartPolicy(ctx, a.id, a.policy, a.retries)
		if a.running {
			_ = e.dockerJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(a.id)+"/start", nil, nil)
		}
	}
}

// composeNetworks — сети с явным name: есть — используются как есть, нет — создаются (bridge, метка trassa.shared).
func (e *Env) composeNetworks(ctx context.Context, names []string) error {
	for _, n := range names {
		err := e.dockerJSON(ctx, http.MethodGet, "/networks/"+url.PathEscape(n), nil, nil)
		if err == nil {
			continue
		}
		if !notFound(err) {
			return err
		}
		b, _ := json.Marshal(map[string]any{"Name": n, "Driver": "bridge", "CheckDuplicate": true,
			"Labels": map[string]string{LabelShared: "true"}})
		if err := e.dockerJSON(ctx, http.MethodPost, "/networks/create", bytes.NewReader(b), nil); err != nil &&
			!strings.Contains(err.Error(), "HTTP 409") {
			return err
		}
	}
	return nil
}

// composeBinds — папки сервера: есть — путь после ссылок должен остаться в разрешённых; нет — создаётся без
// перехода по ссылкам (Docker не создаёт папки: create_host_path: false).
func (e *Env) composeBinds(binds []hostBind) error {
	root := "/"
	if e.Root != "" {
		r, err := filepath.EvalSymlinks(e.Root)
		if err != nil {
			return err
		}
		root = r
	}
	seen := map[string]bool{}
	paths := make([]string, 0, len(binds))
	for _, b := range binds {
		if !seen[b.Path] {
			seen[b.Path] = true
			paths = append(paths, b.Path)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		real, err := filepath.EvalSymlinks(e.path(p))
		switch {
		case err == nil:
			rel, rerr := filepath.Rel(root, real)
			if rerr != nil || strings.HasPrefix(rel, "..") || !HostPathOK("/"+filepath.ToSlash(rel)) {
				return forbidden("папка сервера %s ведёт вне разрешённых", p)
			}
			st, err := os.Stat(real)
			if err != nil || !(st.IsDir() || st.Mode().IsRegular()) {
				return forbidden("папка сервера %s: не каталог и не файл", p)
			}
			// Папка стека или дома (.env, .ssh, .docker) целиком не монтируется: скрытый файл на её первом уровне — отказ.
			if st.IsDir() {
				if hidden, err := hiddenEntry(real); err != nil {
					return err
				} else if hidden != "" {
					return forbidden("папка сервера %s: в ней скрытый файл %s — смонтируйте подпапку с данными", p, hidden)
				}
			}
		case errors.Is(err, os.ErrNotExist):
			fd, err := fsutil.MkdirAllNoFollow(e.path(p), 0o755)
			if err != nil {
				return fmt.Errorf("папка сервера %s: %w", p, err)
			}
			_ = closeFD(fd)
		default:
			return err
		}
	}
	return nil
}

// hiddenEntry — первое имя на «.» в каталоге (без обхода вглубь: каталог данных бывает огромным).
func hiddenEntry(dir string) (string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return "", err
	}
	defer f.Close()
	for {
		names, err := f.Readdirnames(1024)
		for _, n := range names {
			if strings.HasPrefix(n, ".") {
				return n, nil
			}
		}
		if err == io.EOF {
			return "", nil
		}
		if err != nil {
			return "", err
		}
	}
}
