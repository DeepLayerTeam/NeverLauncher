// Пакет lanmdns реализует обнаружение DNS-SD для Backend Launcher без добавления сетевого корня
// доверия. Все результаты недоверенные до закреплённой проверки TLS.
package lanmdns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

const Service = "_launcher._tcp.local."
const multicast = "224.0.0.251:5353"
const maxMessage = 9000

type record struct {
	name   string
	typ    uint16
	class  uint16
	ttl    uint32
	data   []byte
	offset int
}
type question struct {
	name string
	typ  uint16
}

func putName(b *bytes.Buffer, name string) error {
	name = strings.TrimSuffix(name, ".")
	if len(name) > 253 || name == "" {
		return errors.New("Недопустимое DNS-имя")
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("Недопустимая DNS-метка")
		}
		b.WriteByte(byte(len(label)))
		b.WriteString(label)
	}
	b.WriteByte(0)
	return nil
}
func getName(p []byte, pos *int) (string, error) {
	labels := make([]string, 0, 8)
	cur := *pos
	after := 0
	seen := map[int]bool{}
	for jumps := 0; jumps < 32; jumps++ {
		if cur >= len(p) {
			return "", errors.New("Укороченное имя DNS")
		}
		if seen[cur] {
			return "", errors.New("Циклическая компрессия DNS")
		}
		seen[cur] = true
		n := int(p[cur])
		if n&0xc0 == 0xc0 {
			if cur+1 >= len(p) {
				return "", errors.New("Укороченный указатель компрессии")
			}
			ptr := int(n&0x3f)<<8 | int(p[cur+1])
			if ptr >= cur {
				return "", errors.New("Указатель компрессии DNS направлен вперёд")
			}
			if after == 0 {
				after = cur + 2
			}
			cur = ptr
			continue
		}
		if n&0xc0 != 0 || n > 63 {
			return "", errors.New("Некорректное значение: длина DNS-метки")
		}
		cur++
		if n == 0 {
			if after != 0 {
				*pos = after
			} else {
				*pos = cur
			}
			if len(labels) == 0 {
				return ".", nil
			}
			return strings.Join(labels, ".") + ".", nil
		}
		if cur+n > len(p) {
			return "", errors.New("Укороченная метка DNS")
		}
		labels = append(labels, string(p[cur:cur+n]))
		cur += n
		if len(strings.Join(labels, ".")) > 253 {
			return "", errors.New("Слишком длинное имя DNS")
		}
	}
	return "", errors.New("Превышена глубина рекурсии компрессии DNS")
}
func appendRecord(b *bytes.Buffer, name string, typ uint16, ttl uint32, data []byte) error {
	if err := putName(b, name); err != nil {
		return err
	}
	_ = binary.Write(b, binary.BigEndian, typ)
	_ = binary.Write(b, binary.BigEndian, uint16(1))
	_ = binary.Write(b, binary.BigEndian, ttl)
	_ = binary.Write(b, binary.BigEndian, uint16(len(data)))
	_, _ = b.Write(data)
	return nil
}
func payloadName(name string) []byte { var b bytes.Buffer; _ = putName(&b, name); return b.Bytes() }
func buildQuery() []byte {
	var b bytes.Buffer
	b.Write(make([]byte, 12))
	p := b.Bytes()
	binary.BigEndian.PutUint16(p[4:6], 1)
	_ = putName(&b, Service)
	_ = binary.Write(&b, binary.BigEndian, uint16(12))
	_ = binary.Write(&b, binary.BigEndian, uint16(1))
	return b.Bytes()
}
func parsePacket(p []byte) ([]question, []record, error) {
	if len(p) < 12 || len(p) > maxMessage {
		return nil, nil, errors.New("Недопустимая длина пакета DNS")
	}
	countq := int(binary.BigEndian.Uint16(p[4:6]))
	count := int(binary.BigEndian.Uint16(p[6:8])) + int(binary.BigEndian.Uint16(p[8:10])) + int(binary.BigEndian.Uint16(p[10:12]))
	if countq > 100 || count > 100 {
		return nil, nil, errors.New("Слишком много записей в пакете DNS")
	}
	at := 12
	qs := make([]question, 0, countq)
	rr := make([]record, 0, count)
	for i := 0; i < countq; i++ {
		name, err := getName(p, &at)
		if err != nil {
			return nil, nil, err
		}
		if at+4 > len(p) {
			return nil, nil, errors.New("Усечённый DNS-запрос")
		}
		qs = append(qs, question{name, binary.BigEndian.Uint16(p[at : at+2])})
		at += 4
	}
	for i := 0; i < count; i++ {
		name, err := getName(p, &at)
		if err != nil {
			return nil, nil, err
		}
		if at+10 > len(p) {
			return nil, nil, errors.New("Усечённая DNS-запись")
		}
		typ := binary.BigEndian.Uint16(p[at : at+2])
		class := binary.BigEndian.Uint16(p[at+2 : at+4])
		ttl := binary.BigEndian.Uint32(p[at+4 : at+8])
		size := int(binary.BigEndian.Uint16(p[at+8 : at+10]))
		at += 10
		if at+size > len(p) {
			return nil, nil, errors.New("Усечённые данные DNS-записи")
		}
		rr = append(rr, record{name, typ, class, ttl, p[at : at+size], at})
		at += size
	}
	return qs, rr, nil
}
func encodeTXT(fields ...string) ([]byte, error) {
	var b bytes.Buffer
	for _, v := range fields {
		if len(v) > 255 {
			return nil, fmt.Errorf("Запись DNS TXT слишком длинная")
		}
		b.WriteByte(byte(len(v)))
		b.WriteString(v)
	}
	return b.Bytes(), nil
}
func decodeTXT(data []byte) (map[string]string, error) {
	m := make(map[string]string)
	for len(data) > 0 {
		n := int(data[0])
		data = data[1:]
		if n > len(data) {
			return nil, errors.New("Слишком короткая запись TXT")
		}
		entry := string(data[:n])
		data = data[n:]
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			m[strings.ToLower(k)] = v
		}
	}
	return m, nil
}

// A LAN publisher and multicast receiver must use the same usable interface.
// A VPN/tunnel or inactive adapter with an IPv4 address is not sufficient.
type lanIPv4 struct {
	IP        net.IP
	Interface net.Interface
}

func multicastInterfaces() ([]lanIPv4, error) {
	list, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var result []lanIPv4
	for _, iface := range list {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addrs {
			ipnet, ok := address.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipnet.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
			result = append(result, lanIPv4{IP: ip, Interface: iface})
		}
	}
	if len(result) == 0 {
		return nil, errors.New("Не найден подходящий интерфейс локальной сети IPv4 с поддержкой multicast")
	}
	return result, nil
}

func interfaceForMulticastIP(ip net.IP) (*net.Interface, error) {
	entries, err := multicastInterfaces()
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IP.Equal(ip) {
			iface := entry.Interface
			return &iface, nil
		}
	}
	return nil, errors.New("Для IPv4-адреса отсутствует активный multicast-интерфейс LAN")
}

func ipForInterface() ([]net.IP, error) {
	entries, err := multicastInterfaces()
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	seen := map[string]bool{}
	for _, entry := range entries {
		if !seen[entry.IP.String()] {
			ips = append(ips, entry.IP)
			seen[entry.IP.String()] = true
		}
	}
	return ips, nil
}
