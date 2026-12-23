package handler

import (
	"crypto/md5"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/viper"
)

// fakeStorage is a path-style S3 endpoint; objects are keyed "bucket/key".
type fakeStorage struct {
	mu      sync.Mutex
	objects map[string]string
	deleted []string
	// refuse answers a request for an object with 403, which the SDK does not retry. It runs under the lock.
	refuse func(method, path string) bool
}

func (s *fakeStorage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/")
	body, _ := io.ReadAll(r.Body)
	if r.Method != http.MethodPost && s.refused(r.Method, path) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Query().Has("delete"):
		var req struct {
			Objects []struct {
				Key string `xml:"Key"`
			} `xml:"Object"`
		}
		_ = xml.Unmarshal(body, &req)
		for _, o := range req.Objects {
			object := strings.TrimSuffix(path, "/") + "/" + o.Key
			if s.refused(http.MethodDelete, object) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			s.remove(object)
		}
		fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><DeleteResult></DeleteResult>`)
	case r.Method == http.MethodDelete:
		s.remove(path)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPut && r.Header.Get("X-Amz-Copy-Source") != "":
		source, _ := url.PathUnescape(strings.TrimPrefix(r.Header.Get("X-Amz-Copy-Source"), "/"))
		content, ok := s.objects[source]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		s.objects[path] = content
		fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><CopyObjectResult></CopyObjectResult>`)
	case r.Method == http.MethodPut:
		s.objects[path] = string(body)
	case r.Method == http.MethodHead, r.Method == http.MethodGet:
		content, ok := s.objects[path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("ETag", fmt.Sprintf(`"%x"`, md5.Sum([]byte(content))))
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		if r.Method == http.MethodGet {
			fmt.Fprint(w, content)
		}
	}
}

func (s *fakeStorage) refused(method, path string) bool {
	return s.refuse != nil && s.refuse(method, path)
}

func (s *fakeStorage) refuseWhen(refuse func(method, path string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuse = refuse
}

// paths returns the stored objects whose path contains part.
func (s *fakeStorage) paths(part string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var found []string
	for path := range s.objects {
		if strings.Contains(path, part) {
			found = append(found, path)
		}
	}
	sort.Strings(found)
	return found
}

func (s *fakeStorage) remove(path string) {
	delete(s.objects, path)
	s.deleted = append(s.deleted, path)
}

func (s *fakeStorage) get(path string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	content, ok := s.objects[path]
	return content, ok
}

func (s *fakeStorage) deletedPaths() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.deleted...)
}

// The storage client is cached per process for the global viper, so one fake endpoint serves every test here.
var (
	fakeStorageOnce   sync.Once
	sharedFakeStorage = &fakeStorage{}
)

func useFakeStorage(t *testing.T) *fakeStorage {
	t.Helper()
	fakeStorageOnce.Do(func() {
		srv := httptest.NewServer(sharedFakeStorage)
		for k, v := range map[string]any{
			"STORAGE_DRIVER": "aws", "S3_API_ENDPOINT": srv.URL, "S3_ENDPOINT": srv.URL + "/public", "S3_FORCE_PATH_STYLE": true,
			"S3_REGION": "us-east-1", "S3_ACCESS_KEY": "test", "S3_SECRET_KEY": "test", "S3_DISABLE_OBJECT_ACL": true,
			"S3_BUCKET_NAME": "public", "S3_BUCKET_NAME_PRIVATE": "private", "API_URL": "http://api.test",
		} {
			viper.Set(k, v)
		}
	})
	sharedFakeStorage.mu.Lock()
	defer sharedFakeStorage.mu.Unlock()
	sharedFakeStorage.objects, sharedFakeStorage.deleted, sharedFakeStorage.refuse = map[string]string{}, nil, nil
	return sharedFakeStorage
}
