package dataformat

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"

	mapsutil "github.com/projectdiscovery/utils/maps"
)

type MultiPartForm struct {
	boundary      string
	filesMetadata map[string]FileMetadata
	// fileParts holds the metadata of every file of a field in the order
	// they were decoded, so repeated file fields keep their own filename
	// and content type when encoded again
	fileParts map[string][]FileMetadata
}

type FileMetadata struct {
	ContentType string
	Filename    string
}

var (
	_ DataFormat = &MultiPartForm{}
)

// NewMultiPartForm returns a new MultiPartForm encoder
func NewMultiPartForm() *MultiPartForm {
	return &MultiPartForm{
		filesMetadata: make(map[string]FileMetadata),
	}
}

// SetFileMetadata sets the file metadata for a given field name
func (m *MultiPartForm) SetFileMetadata(fieldName string, metadata FileMetadata) {
	if m.filesMetadata == nil {
		m.filesMetadata = make(map[string]FileMetadata)
	}

	m.filesMetadata[fieldName] = metadata
	// an explicit metadata replaces what was decoded for this field
	delete(m.fileParts, fieldName)
}

// GetFileMetadata gets the file metadata for a given field name
func (m *MultiPartForm) GetFileMetadata(fieldName string) (FileMetadata, bool) {
	if m.filesMetadata == nil {
		return FileMetadata{}, false
	}

	metadata, exists := m.filesMetadata[fieldName]

	return metadata, exists
}

// IsType returns true if the data is MultiPartForm encoded
func (m *MultiPartForm) IsType(data string) bool {
	// This method should be implemented to detect if the data is multipart form encoded
	return false
}

// Encode encodes the data into MultiPartForm format
func (m *MultiPartForm) Encode(data KV) (string, error) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	if err := w.SetBoundary(m.boundary); err != nil {
		return "", err
	}

	var Itererr error
	data.Iterate(func(key string, value any) bool {
		var fw io.Writer
		var err error

		if fileMetadata, ok := m.filesMetadata[key]; ok {
			if filesArray, isArray := value.([]any); isArray {
				parts := m.fileParts[key]
				for i, file := range filesArray {
					metadata := fileMetadata
					if len(parts) == len(filesArray) {
						metadata = parts[i]
					}

					h := make(textproto.MIMEHeader)
					h.Set("Content-Disposition",
						fmt.Sprintf(`form-data; name=%q; filename=%q`,
							key, metadata.Filename))
					h.Set("Content-Type", metadata.ContentType)

					if fw, err = w.CreatePart(h); err != nil {
						Itererr = err
						return false
					}

					if _, err = fw.Write([]byte(file.(string))); err != nil {
						Itererr = err
						return false
					}
				}

				return true
			}
		}

		// Add field
		var values []string
		switch v := value.(type) {
		case nil:
			values = []string{""}
		case string:
			values = []string{v}
		case []string:
			values = v
		case []any:
			values = make([]string, len(v))
			for i, item := range v {
				if item == nil {
					values[i] = ""
				} else {
					values[i] = fmt.Sprint(item)
				}
			}
		default:
			values = []string{fmt.Sprintf("%v", v)}
		}

		for _, val := range values {
			if fw, err = w.CreateFormField(key); err != nil {
				Itererr = err
				return false
			}
			if _, err = fw.Write([]byte(val)); err != nil {
				Itererr = err
				return false
			}
		}
		return true
	})
	if Itererr != nil {
		return "", Itererr
	}

	_ = w.Close()
	return b.String(), nil
}

// ParseBoundary parses the boundary from the content type
func (m *MultiPartForm) ParseBoundary(contentType string) error {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return err
	}
	m.boundary = params["boundary"]
	if m.boundary == "" {
		return fmt.Errorf("no boundary found in the content type")
	}

	// NOTE(dwisiswant0): boundary cannot exceed 70 characters according to
	// RFC-2046.
	if len(m.boundary) > 70 {
		return fmt.Errorf("boundary exceeds maximum length of 70 characters")
	}

	return nil
}

// Decode decodes the data from MultiPartForm format
func (m *MultiPartForm) Decode(data string) (KV, error) {
	if m.boundary == "" {
		return KV{}, fmt.Errorf("boundary not set, call ParseBoundary first")
	}

	r := multipart.NewReader(bytes.NewBufferString(data), m.boundary)

	if m.filesMetadata == nil {
		m.filesMetadata = make(map[string]FileMetadata)
	}
	m.fileParts = make(map[string][]FileMetadata)

	// read the parts one by one so fields keep the order of the request
	// instead of the random order of a Go map
	var order []string
	values := make(map[string][]string)
	files := make(map[string][]any)
	fileParts := make(map[string][]FileMetadata)

	for {
		part, err := r.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return KV{}, err
		}

		key := part.FormName()
		if key == "" {
			_ = part.Close()
			continue
		}

		content, err := io.ReadAll(part)
		_ = part.Close()
		if err != nil {
			return KV{}, err
		}

		if _, seen := values[key]; !seen {
			if _, seen = files[key]; !seen {
				order = append(order, key)
			}
		}

		if part.FileName() != "" {
			files[key] = append(files[key], string(content))
			fileParts[key] = append(fileParts[key], FileMetadata{
				ContentType: part.Header.Get("Content-Type"),
				Filename:    part.FileName(),
			})
			continue
		}
		values[key] = append(values[key], string(content))
	}

	result := mapsutil.NewOrderedMap[string, any]()
	for _, key := range order {
		// a field that carries files is a file field
		if contents, ok := files[key]; ok {
			result.Set(key, contents)
			m.fileParts[key] = fileParts[key]
			// NOTE(dwisiswant0): store the first file's metadata instead of the
			// last one
			m.filesMetadata[key] = fileParts[key][0]
			continue
		}
		if len(values[key]) > 1 {
			result.Set(key, values[key])
		} else {
			result.Set(key, values[key][0])
		}
	}
	return KVOrderedMap(&result), nil
}

// Name returns the name of the encoder
func (m *MultiPartForm) Name() string {
	return "multipart/form-data"
}
