package console

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"Lscan/internal/ledger"
)

// 项目 = 资产/业务线的归档单位。任务挂项目，项目页按项目索引历史任务与命中。

func (s *Server) handleProjects(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.led.Projects()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []ledger.Project{}
		}
		unfiled, _ := s.led.UnfiledTasks()
		writeJSON(w, http.StatusOK, map[string]any{
			"items":   list,
			"total":   len(list),
			"unfiled": unfiled,
		})
	case http.MethodPost:
		var body projectBody
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p, err := s.led.CreateProject(body.Name, body.Note, body.Targets)
		if err != nil {
			writeProjectErr(w, err)
			return
		}
		s.log.Info("已创建项目 #%d %s", p.ID, p.Name)
		writeJSON(w, http.StatusOK, p)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET/POST")
	}
}

type projectBody struct {
	Name    string `json:"name"`
	Note    string `json:"note"`
	Targets string `json:"targets"`
}

func writeProjectErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ledger.ErrProjectName):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ledger.ErrProjectExists):
		writeErr(w, http.StatusConflict, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

func (s *Server) handleProjectItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/projects/")
	idStr, action := rest, ""
	if i := strings.Index(rest, "/"); i >= 0 {
		idStr, action = rest[:i], rest[i+1:]
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "项目 ID 非法")
		return
	}
	if action != "" && action != "tasks" {
		writeErr(w, http.StatusNotFound, "未知的项目接口")
		return
	}

	switch {
	case r.Method == http.MethodGet:
		p, err := s.led.Project(id)
		if err != nil {
			writeErr(w, http.StatusNotFound, "项目不存在")
			return
		}
		list, err := s.tasksList(id, "", atoiDefault(r.URL.Query().Get("limit"), 100), 0)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"project": p, "tasks": list})

	case r.Method == http.MethodPost && action == "":
		var body projectBody
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p, err := s.led.UpdateProject(id, body.Name, body.Note, body.Targets)
		if err != nil {
			if errors.Is(err, ledger.ErrProjectName) || errors.Is(err, ledger.ErrProjectExists) {
				writeProjectErr(w, err)
				return
			}
			writeErr(w, http.StatusNotFound, "项目不存在")
			return
		}
		writeJSON(w, http.StatusOK, p)

	case r.Method == http.MethodDelete && action == "":
		if err := s.led.DeleteProject(id); err != nil {
			writeErr(w, http.StatusNotFound, "项目不存在")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})

	default:
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET/POST/DELETE")
	}
}
