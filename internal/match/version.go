package match

import (
	"strconv"
	"strings"
)

func Compare(a, b string) int {
	fieldsA := strings.Split(normalize(a), ".")
	fieldsB := strings.Split(normalize(b), ".")
	length := len(fieldsA)
	if len(fieldsB) > length {
		length = len(fieldsB)
	}
	for index := 0; index < length; index++ {
		fieldA := field(fieldsA, index)
		fieldB := field(fieldsB, index)
		if cmp := compareField(fieldA, fieldB); cmp != 0 {
			return cmp
		}
	}
	return 0
}

func InRange(version, startIncluding, startExcluding, endIncluding, endExcluding string) bool {
	if startIncluding != "" && Compare(version, startIncluding) < 0 {
		return false
	}
	if startExcluding != "" && Compare(version, startExcluding) <= 0 {
		return false
	}
	if endIncluding != "" && Compare(version, endIncluding) > 0 {
		return false
	}
	if endExcluding != "" && Compare(version, endExcluding) >= 0 {
		return false
	}
	return true
}

func normalize(version string) string {
	version = strings.TrimSpace(strings.ToLower(version))
	version = strings.TrimPrefix(version, "v")
	replacer := strings.NewReplacer("-", ".", "_", ".", "+", ".")
	return replacer.Replace(version)
}

func field(fields []string, index int) string {
	if index < len(fields) {
		return fields[index]
	}
	return "0"
}

func compareField(a, b string) int {
	numA, restA := splitNumeric(a)
	numB, restB := splitNumeric(b)
	if numA != numB {
		if numA < numB {
			return -1
		}
		return 1
	}
	if restA == restB {
		return 0
	}
	if restA == "" {
		return 1
	}
	if restB == "" {
		return -1
	}
	if restA < restB {
		return -1
	}
	return 1
}

func splitNumeric(value string) (int, string) {
	index := 0
	for index < len(value) && value[index] >= '0' && value[index] <= '9' {
		index++
	}
	if index == 0 {
		return 0, value
	}
	number, _ := strconv.Atoi(value[:index])
	return number, value[index:]
}
