// Opt-in protoc plugin generating fixed/dynamic POD message headers.
//
// Usage: protoc --plugin=protoc-gen-cyber=... --cyber_out=<dir> file.proto
// For each input file <stem>.proto it emits <stem>.cyber.h defining
// <package>::pod::<Message> descriptors with a validated binary layout.

#include <google/protobuf/compiler/code_generator.h>
#include <google/protobuf/compiler/plugin.h>
#include <google/protobuf/descriptor.h>
#include <google/protobuf/io/printer.h>
#include <google/protobuf/io/zero_copy_stream.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace {

using google::protobuf::Descriptor;
using google::protobuf::EnumDescriptor;
using google::protobuf::FieldDescriptor;
using google::protobuf::FileDescriptor;
using google::protobuf::compiler::CodeGenerator;
using google::protobuf::compiler::GeneratorContext;
using google::protobuf::io::ZeroCopyOutputStream;

constexpr const char* kHelperNs = "::apollo::cyber::message::dynamic_pod";

const char* kCppKeywords[] = {
    "alignas",      "alignof",      "and",           "and_eq",
    "asm",          "atomic_cancel", "atomic_commit", "atomic_noexcept",
    "auto",         "bitand",       "bitor",         "bool",
    "break",        "case",         "catch",         "char",
    "char8_t",      "char16_t",     "char32_t",      "class",
    "compl",        "concept",      "const",         "consteval",
    "constexpr",    "constinit",    "const_cast",    "continue",
    "co_await",     "co_return",    "co_yield",      "decltype",
    "default",      "delete",       "do",            "double",
    "dynamic_cast", "else",         "enum",          "explicit",
    "export",       "extern",       "false",         "float",
    "for",          "friend",       "goto",          "if",
    "inline",       "int",          "long",          "mutable",
    "namespace",    "new",          "noexcept",      "not",
    "not_eq",       "nullptr",      "operator",      "or",
    "or_eq",        "private",      "protected",     "public",
    "reflexpr",     "register",     "reinterpret_cast", "requires",
    "return",       "short",        "signed",        "sizeof",
    "static",       "static_assert", "static_cast",  "struct",
    "switch",       "synchronized", "template",      "this",
    "thread_local", "throw",        "true",          "try",
    "typedef",      "typeid",       "typename",      "union",
    "unsigned",     "using",        "virtual",       "void",
    "volatile",     "wchar_t",      "while",         "xor",
    "xor_eq"};

bool IsCppKeyword(const std::string& s) {
  for (const char* kw : kCppKeywords) {
    if (s == kw) return true;
  }
  return false;
}

bool IsReservedFieldName(const std::string& name) {
  if (name.rfind("cyber_", 0) == 0) return true;
  static const std::set<std::string> kReserved = {
      "Proto", "Header", "Sizes", "View", "MutableView",
      "ByteSize", "Init", "Open", "SizesOf", "FromProto", "ToProto",
      "kTypeName", "kTypeHash", "kMagic", "kVersion", "kHeaderSize",
      "CyberValidate", "CyberValidatePayload", "CyberProtoToHeader",
      "CyberHeaderToProto", "CyberProtoToElement", "CyberElementToProto",
      "CyberProtoToPayload", "CyberPayloadToProto", "Element", "h_"};
  return kReserved.count(name) != 0;
}

bool IsReservedMessageName(const std::string& name) {
  static const std::set<std::string> kReserved = {
      "Proto", "Header", "Sizes", "View", "MutableView", "Element"};
  return kReserved.count(name) != 0 || name.rfind("cyber_", 0) == 0;
}

std::string ReplaceAll(std::string s, const std::string& from,
                       const std::string& to) {
  if (from.empty()) return s;
  size_t pos = 0;
  while ((pos = s.find(from, pos)) != std::string::npos) {
    s.replace(pos, from.size(), to);
    pos += to.size();
  }
  return s;
}

std::string ProtoQualified(const Descriptor* d) {
  return "::" + ReplaceAll(d->full_name(), ".", "::");
}

std::string ProtoQualified(const EnumDescriptor* e) {
  return "::" + ReplaceAll(e->full_name(), ".", "::");
}

std::string CppNamespacePrefix(const std::string& package) {
  if (package.empty()) return "::";
  std::string out = "::";
  std::string cur;
  for (char c : package) {
    if (c == '.') {
      out += cur + "::";
      cur.clear();
    } else {
      cur += c;
    }
  }
  out += cur + "::";
  return out;
}

std::string PodShortName(const Descriptor* d) {
  std::string full = d->full_name();
  std::string package = d->file()->package();
  if (!package.empty() && full.rfind(package + ".", 0) == 0) {
    full = full.substr(package.size() + 1);
  }
  return ReplaceAll(full, ".", "_");
}

std::string PodQualified(const Descriptor* d) {
  return CppNamespacePrefix(d->file()->package()) + "pod::" +
         PodShortName(d);
}

std::string ScalarCppType(const FieldDescriptor* f, bool* is_enum) {
  *is_enum = false;
  switch (f->type()) {
    case FieldDescriptor::TYPE_DOUBLE:
      return "double";
    case FieldDescriptor::TYPE_FLOAT:
      return "float";
    case FieldDescriptor::TYPE_INT64:
    case FieldDescriptor::TYPE_SINT64:
    case FieldDescriptor::TYPE_SFIXED64:
      return "int64_t";
    case FieldDescriptor::TYPE_UINT64:
    case FieldDescriptor::TYPE_FIXED64:
      return "uint64_t";
    case FieldDescriptor::TYPE_INT32:
    case FieldDescriptor::TYPE_SINT32:
    case FieldDescriptor::TYPE_SFIXED32:
      return "int32_t";
    case FieldDescriptor::TYPE_UINT32:
    case FieldDescriptor::TYPE_FIXED32:
      return "uint32_t";
    case FieldDescriptor::TYPE_BOOL:
      *is_enum = false;
      return "uint8_t";
    case FieldDescriptor::TYPE_ENUM:
      *is_enum = true;
      return "int32_t";
    default:
      return "";
  }
}

uint64_t Fnv1a64(const std::string& data) {
  uint64_t h = 0xcbf29ce484222325ull;
  for (unsigned char c : data) {
    h ^= c;
    h *= 0x100000001b3ull;
  }
  return h;
}

struct FieldInfo {
  const FieldDescriptor* desc = nullptr;
  bool variable = false;
  bool repeated = false;
  bool is_enum = false;
  bool is_bool = false;
  bool is_message = false;
  bool is_singular_message = false;
  bool is_string = false;
  bool is_bytes = false;
  const Descriptor* msg = nullptr;
  std::string scalar_type;  // C++ type for singular/repeated scalar/enum.
  std::string elem_type;    // Element C++ type for spans/buffers.
  std::string elem_size;    // C++ sizeof expression.
  std::string elem_align;   // C++ alignof expression.
};

struct MsgInfo {
  const Descriptor* desc = nullptr;
  bool fixed = false;
  bool payload_has_checks = false;
  std::vector<FieldInfo> fields;  // Sorted by field number.
  std::string pod_name;
  std::string pod_qualified;
  std::string proto_qualified;
  std::string canonical;
  uint64_t hash = 0;
};

class CyberGenerator : public CodeGenerator {
 public:
  bool Generate(const FileDescriptor* file, const std::string& parameter,
                GeneratorContext* context, std::string* error) const override {
    (void)parameter;
    Generator gen(file, error);
    if (!gen.Run()) return false;
    std::string filename = file->name();
    const std::string suffix = ".proto";
    if (filename.size() > suffix.size() &&
        filename.compare(filename.size() - suffix.size(), suffix.size(),
                         suffix) == 0) {
      filename.resize(filename.size() - suffix.size());
    }
    filename += ".cyber.h";
    std::unique_ptr<ZeroCopyOutputStream> out(context->Open(filename));
    if (!out) {
      *error = "failed to open output file " + filename;
      return false;
    }
    google::protobuf::io::Printer printer(out.get(), '$');
    printer.PrintRaw(gen.content());
    return true;
  }

  uint64_t GetSupportedFeatures() const override { return 0; }

 private:
  class Generator {
   public:
    Generator(const FileDescriptor* file, std::string* error)
        : file_(file), error_(error) {}

    bool Run() {
      if (!ValidatePackage()) return false;
      if (file_->syntax() != FileDescriptor::SYNTAX_PROTO3) {
        return Fail("file '" + file_->name() +
                    "' is not proto3; proto2 schemas (including required "
                    "fields and explicit defaults) are not supported");
      }
      for (const Descriptor* m : FileMessages()) {
        if (!Analyze(m)) return false;
      }
      EmitHeader();
      return true;
    }

    const std::string& content() const { return content_; }

   private:
    bool Fail(const std::string& msg) {
      if (error_->empty()) {
        *error_ = msg;
      }
      return false;
    }

    static void CollectMessages(const Descriptor* m,
                                std::vector<const Descriptor*>* out) {
      out->push_back(m);
      for (int i = 0; i < m->nested_type_count(); ++i) {
        CollectMessages(m->nested_type(i), out);
      }
    }

    std::vector<const Descriptor*> FileMessages() const {
      std::vector<const Descriptor*> out;
      for (int i = 0; i < file_->message_type_count(); ++i) {
        CollectMessages(file_->message_type(i), &out);
      }
      return out;
    }

    bool ValidatePackage() const {
      std::string cur;
      for (char c : file_->package()) {
        if (c == '.') {
          if (IsCppKeyword(cur)) {
            return const_cast<Generator*>(this)->Fail(
                "package component '" + cur + "' is a C++ keyword");
          }
          cur.clear();
        } else {
          cur += c;
        }
      }
      if (!cur.empty() && IsCppKeyword(cur)) {
        return const_cast<Generator*>(this)->Fail(
            "package component '" + cur + "' is a C++ keyword");
      }
      return true;
    }

    bool Analyze(const Descriptor* m) {
      if (infos_.count(m)) return true;
      if (visiting_.count(m)) {
        return Fail("recursive message '" + m->full_name() +
                    "' is not supported");
      }
      visiting_.insert(m);

      const std::string pod_name = PodShortName(m);
      if (IsCppKeyword(pod_name) || IsReservedMessageName(pod_name)) {
        return Fail("unsupported message identifier '" + m->full_name() +
                    "' (maps to reserved C++ name '" + pod_name + "')");
      }
      const std::string pod_qualified = PodQualified(m);
      auto reg = pod_registry_.find(pod_qualified);
      if (reg != pod_registry_.end() && reg->second != m->full_name()) {
        return Fail("message '" + m->full_name() +
                    "' collides with generated C++ type '" + pod_qualified +
                    "' from '" + reg->second + "'");
      }
      pod_registry_[pod_qualified] = m->full_name();

      MsgInfo info;
      info.desc = m;
      info.pod_name = pod_name;
      info.pod_qualified = pod_qualified;
      info.proto_qualified = ProtoQualified(m);

      std::vector<const FieldDescriptor*> fields;
      for (int i = 0; i < m->field_count(); ++i) {
        fields.push_back(m->field(i));
      }
      std::sort(fields.begin(), fields.end(),
                [](const FieldDescriptor* a, const FieldDescriptor* b) {
                  return a->number() < b->number();
                });

      for (const FieldDescriptor* f : fields) {
        if (f->is_required() || f->has_default_value()) {
          return Fail("message '" + m->full_name() + "' field '" + f->name() +
                      "': required/default fields are not supported");
        }
        if (f->has_optional_keyword()) {
          return Fail("message '" + m->full_name() + "' field '" + f->name() +
                      "': optional fields are not supported");
        }
        for (char c : f->name()) {
          if (c >= 'A' && c <= 'Z') {
            return Fail("message '" + m->full_name() + "' field '" +
                        f->name() +
                        "': mixed-case field names are not supported "
                        "(protobuf C++ accessors are lowercased)");
          }
        }
        if (f->containing_oneof() != nullptr) {
          return Fail("message '" + m->full_name() + "' field '" + f->name() +
                      "': oneof fields are not supported");
        }
        if (f->is_map()) {
          return Fail("message '" + m->full_name() + "' field '" + f->name() +
                      "': map fields are not supported");
        }
        if (IsCppKeyword(f->name()) || IsReservedFieldName(f->name())) {
          return Fail("message '" + m->full_name() + "' field '" + f->name() +
                      "': unsupported identifier");
        }
        if (f->type() == FieldDescriptor::TYPE_GROUP) {
          return Fail("message '" + m->full_name() + "' field '" + f->name() +
                      "': group fields are not supported");
        }

        FieldInfo fi;
        fi.desc = f;
        fi.repeated = f->is_repeated();

        if (f->type() == FieldDescriptor::TYPE_MESSAGE) {
          const Descriptor* target = f->message_type();
          if (!Analyze(target)) return false;
          const MsgInfo& ti = infos_.at(target);
          if (!ti.fixed) {
            return Fail("message '" + m->full_name() + "' field '" + f->name() +
                        "': message field requires a fixed-layout message, "
                        "but '" + target->full_name() +
                        "' has variable fields");
          }
          fi.is_message = true;
          fi.msg = target;
          if (fi.repeated) {
            fi.variable = true;
            fi.elem_type = ti.pod_qualified + "::Element";
            fi.elem_size = "sizeof(" + ti.pod_qualified + "::Element)";
            fi.elem_align = "alignof(" + ti.pod_qualified + "::Element)";
          } else {
            fi.is_singular_message = true;
            fi.variable = false;
          }
        } else if (f->type() == FieldDescriptor::TYPE_STRING ||
                   f->type() == FieldDescriptor::TYPE_BYTES) {
          if (fi.repeated) {
            return Fail("message '" + m->full_name() + "' field '" + f->name() +
                        "': repeated string/bytes fields are not supported");
          }
          fi.variable = true;
          fi.is_string = f->type() == FieldDescriptor::TYPE_STRING;
          fi.is_bytes = f->type() == FieldDescriptor::TYPE_BYTES;
          fi.elem_type = "char";
          fi.elem_size = "sizeof(char)";
          fi.elem_align = "alignof(char)";
        } else {
          bool is_enum = false;
          std::string cpp = ScalarCppType(f, &is_enum);
          if (cpp.empty()) {
            return Fail("message '" + m->full_name() + "' field '" + f->name() +
                        "': unsupported field type");
          }
          fi.is_enum = is_enum;
          fi.is_bool = f->type() == FieldDescriptor::TYPE_BOOL;
          fi.scalar_type = cpp;
          fi.elem_type = cpp;
          fi.elem_size = "sizeof(" + cpp + ")";
          fi.elem_align = "alignof(" + cpp + ")";
          fi.variable = fi.repeated;
        }
        info.fields.push_back(fi);
      }

      info.fixed = true;
      for (const FieldInfo& fi : info.fields) {
        if (fi.variable) {
          info.fixed = false;
        }
        if (fi.is_bool || fi.is_singular_message) {
          info.payload_has_checks = true;
        }
      }
      info.canonical = CanonicalMessage(m);
      info.hash = Fnv1a64(info.canonical);

      visiting_.erase(m);
      infos_.emplace(m, std::move(info));
      return true;
    }

    std::string CanonicalMessage(const Descriptor* m) {
      auto it = canonical_cache_.find(m);
      if (it != canonical_cache_.end()) return it->second;
      std::string s = "message:" + m->full_name() + "{";
      std::vector<const FieldDescriptor*> fields;
      for (int i = 0; i < m->field_count(); ++i) {
        fields.push_back(m->field(i));
      }
      std::sort(fields.begin(), fields.end(),
                [](const FieldDescriptor* a, const FieldDescriptor* b) {
                  return a->number() < b->number();
                });
      for (const FieldDescriptor* f : fields) {
        s += "f";
        s += std::to_string(f->number());
        s += ":" + f->name();
        s += f->is_repeated() ? ":rep:" : ":one:";
        s += std::to_string(static_cast<int>(f->type()));
        if (f->type() == FieldDescriptor::TYPE_MESSAGE) {
          s += ":msg(" + CanonicalMessage(f->message_type()) + ")";
          s += ":elem(" + CanonicalElement(f->message_type()) + ")";
        } else if (f->type() == FieldDescriptor::TYPE_ENUM) {
          const EnumDescriptor* e = f->enum_type();
          s += ":enum:" + e->full_name() + "[";
          std::vector<const google::protobuf::EnumValueDescriptor*> vals;
          for (int i = 0; i < e->value_count(); ++i) {
            vals.push_back(e->value(i));
          }
          std::sort(vals.begin(), vals.end(),
                    [](const google::protobuf::EnumValueDescriptor* a,
                       const google::protobuf::EnumValueDescriptor* b) {
                      if (a->number() != b->number())
                        return a->number() < b->number();
                      return a->name() < b->name();
                    });
          for (const auto* v : vals) {
            s += v->name() + "=" + std::to_string(v->number()) + ",";
          }
          s += "]";
        }
        s += ";";
      }
      s += "}";
      canonical_cache_[m] = s;
      return s;
    }

    std::string CanonicalElement(const Descriptor* m) {
      auto it = element_canonical_cache_.find(m);
      if (it != element_canonical_cache_.end()) return it->second;
      std::string s = "elem:" + m->full_name() + "{";
      std::vector<const FieldDescriptor*> fields;
      for (int i = 0; i < m->field_count(); ++i) {
        fields.push_back(m->field(i));
      }
      std::sort(fields.begin(), fields.end(),
                [](const FieldDescriptor* a, const FieldDescriptor* b) {
                  return a->number() < b->number();
                });
      for (const FieldDescriptor* f : fields) {
        s += "f";
        s += std::to_string(f->number());
        s += ":" + f->name();
        s += ":" + std::to_string(static_cast<int>(f->type()));
        if (f->type() == FieldDescriptor::TYPE_MESSAGE) {
          s += ":elem(" + CanonicalElement(f->message_type()) + ")";
        } else if (f->type() == FieldDescriptor::TYPE_ENUM) {
          s += ":enum:" + f->enum_type()->full_name();
        }
        s += ";";
      }
      s += "}";
      element_canonical_cache_[m] = s;
      return s;
    }

    void EmitLine(const std::string& line = std::string()) {
      content_ += line;
      content_ += "\n";
    }

    void EmitHeader() {
      std::string guard = file_->name();
      for (char& c : guard) {
        if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') &&
            !(c >= '0' && c <= '9')) {
          c = '_';
        } else if (c >= 'a' && c <= 'z') {
          c = static_cast<char>(c - 'a' + 'A');
        }
      }
      guard = "CYBER_GENERATED_" + guard + "_";
      std::ostringstream guard_hash;
      guard_hash << std::hex << Fnv1a64(file_->name());
      guard += guard_hash.str() + "_H_";

      EmitLine("// Generated by protoc-gen-cyber. Do not edit.");
      EmitLine("#ifndef " + guard);
      EmitLine("#define " + guard);
      EmitLine();
      EmitLine("#include <algorithm>");
      EmitLine("#include <cstddef>");
      EmitLine("#include <cstdint>");
      EmitLine("#include <cstring>");
      EmitLine("#include <optional>");
      EmitLine("#include <span>");
      EmitLine("#include <string>");
      EmitLine("#include <type_traits>");
      EmitLine();
      EmitLine("#include \"cyber/message/dynamic_pod.h\"");
      std::string pb_header = file_->name();
      if (pb_header.size() >= 6 &&
          pb_header.compare(pb_header.size() - 6, 6, ".proto") == 0) {
        pb_header.resize(pb_header.size() - 6);
      }
      EmitLine("#include \"" + pb_header + ".pb.h\"");

      std::map<std::string, std::string> dep_headers;
      for (const Descriptor* m : FileMessages()) {
        for (int i = 0; i < m->field_count(); ++i) {
          const FieldDescriptor* f = m->field(i);
          if (f->type() == FieldDescriptor::TYPE_MESSAGE) {
            const FileDescriptor* df = f->message_type()->file();
            if (df != file_) {
              std::string h = df->name();
              if (h.size() >= 6 && h.compare(h.size() - 6, 6, ".proto") == 0) {
                h.resize(h.size() - 6);
              }
              dep_headers[h + ".cyber.h"] = df->name();
            }
          }
        }
      }
      for (const auto& dep : dep_headers) {
        const std::string& h = dep.first;
        const std::string& proto = dep.second;
        EmitLine("#if !__has_include(\"" + h + "\")");
        EmitLine("#error Missing companion header \"" + h +
                 "\" for imported proto \"" + proto +
                 "\"; add \"" + proto +
                 "\" to PROTO in cyber_generate_dynamic(PROTO ...) or provide "
                 "a pre-generated \"" + h + "\" on the include path");
        EmitLine("#endif");
        EmitLine("#include \"" + h + "\"");
      }
      EmitLine();

      std::vector<std::string> ns_parts;
      {
        std::string cur;
        for (char c : file_->package()) {
          if (c == '.') {
            ns_parts.push_back(cur);
            cur.clear();
          } else {
            cur += c;
          }
        }
        if (!cur.empty()) ns_parts.push_back(cur);
      }
      for (const std::string& n : ns_parts) {
        EmitLine("namespace " + n + " {");
      }
      EmitLine("namespace pod {");
      EmitLine();

      std::set<const Descriptor*> emitted;
      for (const Descriptor* m : FileMessages()) {
        EmitMessageTopo(m, emitted);
      }

      EmitLine("}  // namespace pod");
      for (auto it = ns_parts.rbegin(); it != ns_parts.rend(); ++it) {
        EmitLine("}  // namespace " + *it);
      }
      EmitLine();
      EmitLine("#endif  // " + guard);
    }

    void EmitMessageTopo(const Descriptor* m,
                         std::set<const Descriptor*>& emitted) {
      if (emitted.count(m)) return;
      const MsgInfo& info = infos_.at(m);
      for (const FieldInfo& fi : info.fields) {
        if (fi.is_message && fi.msg->file() == file_) {
          EmitMessageTopo(fi.msg, emitted);
        }
      }
      emitted.insert(m);
      EmitMessage(info);
    }

    std::string OffsetMember(const FieldInfo& fi) const {
      return "cyber_" + fi.desc->name() + "_offset";
    }

    std::string CountMember(const FieldInfo& fi) const {
      return "cyber_" + fi.desc->name() + "_count";
    }

    std::string HasMember(const FieldInfo& fi) const {
      return "cyber_" + fi.desc->name() + "_has";
    }

    void EmitPayloadFields(const MsgInfo& info, const std::string& indent) {
      for (const FieldInfo& fi : info.fields) {
        if (fi.variable) continue;
        const std::string name = fi.desc->name();
        if (fi.is_singular_message) {
          const MsgInfo& ti = infos_.at(fi.msg);
          EmitLine(indent + ti.pod_qualified + "::Element " + name + ";");
          EmitLine(indent + "uint8_t " + HasMember(fi) + ";");
        } else {
          EmitLine(indent + fi.scalar_type + " " + name + ";");
        }
      }
    }

    void EmitMessage(const MsgInfo& info) {
      const Descriptor* m = info.desc;
      EmitLine("struct " + info.pod_name + " {");
      EmitLine("  using Proto = " + info.proto_qualified + ";");
      EmitLine("  static constexpr const char* kTypeName = \"" +
               m->full_name() + "\";");
      EmitLine(std::string("  static constexpr uint32_t kMagic = ") +
               kHelperNs + "::kMagic;");
      EmitLine(std::string("  static constexpr uint32_t kVersion = ") +
               kHelperNs + "::kVersion;");
      std::ostringstream hash;
      hash << "0x" << std::hex << info.hash << "ull";
      EmitLine("  static constexpr uint64_t kTypeHash = " + hash.str() + ";");
      EmitLine();

      if (info.fixed) {
        EmitLine("  struct Element {");
        EmitPayloadFields(info, "    ");
        EmitLine("  };");
        EmitLine("  static_assert(std::is_standard_layout_v<Element> &&");
        EmitLine("                std::is_trivially_copyable_v<Element>);");
        EmitLine("  static_assert(sizeof(Element) <= " +
                 std::string(kHelperNs) + "::kMaxFrameBytes);");
        EmitLine();
      }

      EmitLine("  struct Header {");
      EmitLine("    uint32_t cyber_magic;");
      EmitLine("    uint32_t cyber_version;");
      EmitLine("    uint64_t cyber_type_hash;");
      EmitLine("    uint64_t cyber_header_size;");
      EmitLine("    uint64_t cyber_total_size;");
      EmitPayloadFields(info, "    ");
      for (const FieldInfo& fi : info.fields) {
        if (fi.variable) {
          EmitLine("    uint64_t " + OffsetMember(fi) + ";");
          EmitLine("    uint64_t " + CountMember(fi) + ";");
        }
      }
      EmitLine("  };");
      EmitLine("  static_assert(std::is_standard_layout_v<Header> &&");
      EmitLine("                std::is_trivially_copyable_v<Header>);");
      EmitLine("  static_assert(sizeof(Header) <= " + std::string(kHelperNs) +
               "::kMaxFrameBytes);");
      EmitLine("  static constexpr size_t kHeaderSize = sizeof(Header);");
      EmitLine();

      if (info.fixed) {
        EmitLine("  struct Sizes {};");
      } else {
        EmitLine("  struct Sizes {");
        for (const FieldInfo& fi : info.fields) {
          if (fi.variable) {
            EmitLine("    size_t " + fi.desc->name() + " = 0;");
          }
        }
        EmitLine("  };");
      }
      EmitLine();

      // View.
      EmitLine("  struct View {");
      EmitLine("    const Header* operator->() const { return h_; }");
      EmitVariableAccessors(info, false);
      EmitLine();
      EmitLine("   private:");
      EmitLine("    friend struct " + info.pod_name + ";");
      EmitLine("    View(const Header* h, size_t len) : h_(h), cyber_len_(len) {}");
      EmitLine("    const uint8_t* cyber_base() const {");
      EmitLine("      return reinterpret_cast<const uint8_t*>(h_);");
      EmitLine("    }");
      EmitLine("    const Header* h_ = nullptr;");
      EmitLine("    size_t cyber_len_ = 0;");
      EmitLine("  };");
      EmitLine();

      // MutableView.
      EmitLine("  struct MutableView {");
      EmitLine("    Header* operator->() const { return h_; }");
      EmitVariableAccessors(info, true);
      EmitLine();
      EmitLine("   private:");
      EmitLine("    friend struct " + info.pod_name + ";");
      EmitLine("    MutableView(Header* h, size_t len)");
      EmitLine("        : h_(h), cyber_len_(len) {}");
      EmitLine("    uint8_t* cyber_base() const {");
      EmitLine("      return reinterpret_cast<uint8_t*>(h_);");
      EmitLine("    }");
      EmitLine("    Header* h_ = nullptr;");
      EmitLine("    size_t cyber_len_ = 0;");
      EmitLine("  };");
      EmitLine();

      EmitByteSize(info);
      EmitInit(info);
      EmitOpen(info);
      EmitSizesOf(info);
      EmitPayloadConverters(info);
      EmitFromProto(info);
      EmitToProto(info);
      EmitValidate(info);
      if (info.fixed) {
        EmitFixedConverters(info);
      }
      EmitLine("};");
      EmitLine();
    }

    void EmitVariableAccessors(const MsgInfo& info, bool mutable_view) {
      for (const FieldInfo& fi : info.fields) {
        if (!fi.variable) continue;
        const std::string name = fi.desc->name();
        std::string span_elem =
            mutable_view ? fi.elem_type : "const " + fi.elem_type;
        std::string cast_type =
            (mutable_view ? "" : "const ") + fi.elem_type;
        EmitLine("    std::span<" + span_elem + "> " + name + "() const {");
        EmitLine("      return {reinterpret_cast<" + cast_type + "*>(");
        EmitLine("                  cyber_base() + h_->" + OffsetMember(fi) + "),");
        EmitLine("              static_cast<size_t>(h_->" + CountMember(fi) +
                 ")};");
        EmitLine("    }");
      }
    }

    void EmitByteSize(const MsgInfo& info) {
      (void)info;
      const MsgInfo& mi = info;
      EmitLine("  static size_t ByteSize(const Sizes& s) {");
      if (mi.fixed) {
        EmitLine("    (void)s;");
        EmitLine("    return sizeof(Header);");
      } else {
        EmitLine("    uint64_t cursor = sizeof(Header);");
        EmitLine("    uint64_t aligned = 0;");
        EmitLine("    uint64_t bytes = 0;");
        for (const FieldInfo& fi : mi.fields) {
          if (!fi.variable) continue;
          EmitLine("    {");
          EmitLine("      if (!" + std::string(kHelperNs) +
                   "::AlignUp(cursor, " + fi.elem_align +
                   ", &aligned) || aligned > " + std::string(kHelperNs) +
                   "::kMaxFrameBytes) return 0;");
          EmitLine("      cursor = aligned;");
          EmitLine("      if (!" + std::string(kHelperNs) + "::CheckedMul(" +
                   fi.elem_size + ", static_cast<uint64_t>(s." +
                   fi.desc->name() + "), &bytes)) return 0;");
          EmitLine("      if (bytes > " + std::string(kHelperNs) +
                   "::kMaxFrameBytes - cursor) return 0;");
          EmitLine("      cursor += bytes;");
          EmitLine("    }");
        }
        EmitLine("    if (!" + std::string(kHelperNs) +
                 "::AlignUp(cursor, 8, &aligned) || aligned > " +
                 std::string(kHelperNs) + "::kMaxFrameBytes) return 0;");
        EmitLine("    return static_cast<size_t>(aligned);");
      }
      EmitLine("  }");
      EmitLine();
    }

    void EmitInit(const MsgInfo& info) {
      EmitLine("  static std::optional<MutableView> Init(void* buf, size_t len,");
      EmitLine("                                          const Sizes& s) {");
      if (info.fixed) {
        EmitLine("    (void)s;");
        EmitLine("    if (buf == nullptr || len != sizeof(Header))");
        EmitLine("      return std::nullopt;");
      } else {
        EmitLine("    if (buf == nullptr) return std::nullopt;");
        EmitLine("    const size_t need = ByteSize(s);");
        EmitLine("    if (need == 0 || need != len) return std::nullopt;");
      }
      EmitLine("    if (reinterpret_cast<uintptr_t>(buf) % alignof(Header) != 0)");
      EmitLine("      return std::nullopt;");
      EmitLine("    std::memset(buf, 0, len);");
      EmitLine("    Header* h = reinterpret_cast<Header*>(buf);");
      EmitLine("    h->cyber_magic = kMagic;");
      EmitLine("    h->cyber_version = kVersion;");
      EmitLine("    h->cyber_type_hash = kTypeHash;");
      EmitLine("    h->cyber_header_size = sizeof(Header);");
      EmitLine("    h->cyber_total_size = static_cast<uint64_t>(len);");
      if (!info.fixed) {
        EmitLine("    uint64_t cursor = sizeof(Header);");
        EmitLine("    uint64_t aligned = 0;");
        EmitLine("    uint64_t bytes = 0;");
        for (const FieldInfo& fi : info.fields) {
          if (!fi.variable) continue;
          EmitLine("    {");
          EmitLine("      if (!" + std::string(kHelperNs) + "::AlignUp(cursor, " +
                   fi.elem_align + ", &aligned)) return std::nullopt;");
          EmitLine("      cursor = aligned;");
          EmitLine("      h->" + OffsetMember(fi) + " = cursor;");
          EmitLine("      h->" + CountMember(fi) +
                   " = static_cast<uint64_t>(s." + fi.desc->name() + ");");
          EmitLine("      if (!" + std::string(kHelperNs) + "::CheckedMul(" +
                   fi.elem_size + ", h->" + CountMember(fi) +
                   ", &bytes)) return std::nullopt;");
          EmitLine("      cursor += bytes;");
          EmitLine("    }");
        }
      }
      EmitLine("    return MutableView(h, len);");
      EmitLine("  }");
      EmitLine();
    }

    void EmitOpen(const MsgInfo& info) {
      (void)info;
      EmitLine("  static std::optional<View> Open(const void* buf, size_t len) {");
      EmitLine("    if (buf == nullptr || len < sizeof(Header))");
      EmitLine("      return std::nullopt;");
      EmitLine("    if (len > " + std::string(kHelperNs) +
               "::kMaxFrameBytes) return std::nullopt;");
      EmitLine("    if (reinterpret_cast<uintptr_t>(buf) % alignof(Header) != 0)");
      EmitLine("      return std::nullopt;");
      EmitLine("    const Header* h = reinterpret_cast<const Header*>(buf);");
      EmitLine("    if (!CyberValidate(h, static_cast<uint64_t>(len)))");
      EmitLine("      return std::nullopt;");
      EmitLine("    return View(h, len);");
      EmitLine("  }");
      EmitLine();
    }

    void EmitSizesOf(const MsgInfo& info) {
      EmitLine("  static Sizes SizesOf(const Proto& p) {");
      if (info.fixed) {
        EmitLine("    (void)p;");
        EmitLine("    return Sizes{};");
      } else {
        EmitLine("    Sizes s;");
        for (const FieldInfo& fi : info.fields) {
          if (!fi.variable) continue;
          const std::string name = fi.desc->name();
          if (fi.repeated) {
            EmitLine("    s." + name + " = static_cast<size_t>(p." + name +
                     "_size());");
          } else {
            EmitLine("    s." + name + " = p." + name + "().size();");
          }
        }
        EmitLine("    return s;");
      }
      EmitLine("  }");
      EmitLine();
    }

    void EmitPayloadConverters(const MsgInfo& info) {
      EmitLine("  template <typename T>");
      EmitLine("  static void CyberProtoToPayload(const Proto& p, T* o) {");
      EmitLine("    (void)p;");
      EmitLine("    (void)o;");
      for (const FieldInfo& fi : info.fields) {
        if (fi.variable) continue;
        const std::string name = fi.desc->name();
        if (fi.is_singular_message) {
          const MsgInfo& ti = infos_.at(fi.msg);
          EmitLine("    o->" + HasMember(fi) + " = p.has_" + name +
                   "() ? 1 : 0;");
          EmitLine("    if (o->" + HasMember(fi) + " != 0) {");
          EmitLine("      " + ti.pod_qualified + "::CyberProtoToElement(p." +
                   name + "(), &o->" + name + ");");
          EmitLine("    }");
        } else if (fi.is_bool) {
          EmitLine("    o->" + name + " = p." + name + "() ? 1 : 0;");
        } else if (fi.is_enum) {
          EmitLine("    o->" + name + " = static_cast<int32_t>(p." + name +
                   "());");
        } else {
          EmitLine("    o->" + name + " = p." + name + "();");
        }
      }
      EmitLine("  }");
      EmitLine();
      EmitLine("  template <typename T>");
      EmitLine("  static void CyberPayloadToProto(const T& o, Proto* p) {");
      EmitLine("    (void)o;");
      EmitLine("    (void)p;");
      for (const FieldInfo& fi : info.fields) {
        if (fi.variable) continue;
        const std::string name = fi.desc->name();
        if (fi.is_singular_message) {
          const MsgInfo& ti = infos_.at(fi.msg);
          EmitLine("    if (o." + HasMember(fi) + " != 0) {");
          EmitLine("      " + ti.pod_qualified + "::CyberElementToProto(o." +
                   name + ", p->mutable_" + name + "());");
          EmitLine("    } else {");
          EmitLine("      p->clear_" + name + "();");
          EmitLine("    }");
        } else if (fi.is_bool) {
          EmitLine("    p->set_" + name + "(o." + name + " != 0);");
        } else if (fi.is_enum) {
          const std::string etype = ProtoQualified(fi.desc->enum_type());
          EmitLine("    p->set_" + name + "(static_cast<" + etype + ">(o." +
                   name + "));");
        } else {
          EmitLine("    p->set_" + name + "(o." + name + ");");
        }
      }
      EmitLine("  }");
      EmitLine();
      EmitLine("  template <typename T>");
      EmitLine("  static bool CyberValidatePayload(const T& o) {");
      EmitLine("    (void)o;");
      for (const FieldInfo& fi : info.fields) {
        if (fi.variable) continue;
        const std::string name = fi.desc->name();
        if (fi.is_singular_message) {
          const MsgInfo& ti = infos_.at(fi.msg);
          EmitLine("    if (o." + HasMember(fi) + " > 1) return false;");
          EmitLine("    if (o." + HasMember(fi) + " != 0 &&");
          EmitLine("        !" + ti.pod_qualified +
                   "::CyberValidatePayload(o." + name + ")) return false;");
        } else if (fi.is_bool) {
          EmitLine("    if (!" + std::string(kHelperNs) +
                   "::IsValidBool(o." + name + ")) return false;");
        }
      }
      EmitLine("    return true;");
      EmitLine("  }");
      EmitLine();
    }

    void EmitFromProto(const MsgInfo& info) {
      EmitLine("  static bool FromProto(const Proto& p, void* buf, size_t len) {");
      if (info.fixed) {
        EmitLine("    auto mv = Init(buf, len, Sizes{});");
        EmitLine("    if (!mv) return false;");
        EmitLine("    CyberProtoToHeader(p, (*mv).h_);");
        EmitLine("    return true;");
      } else {
        EmitLine("    Sizes s = SizesOf(p);");
        EmitLine("    auto mv = Init(buf, len, s);");
        EmitLine("    if (!mv) return false;");
        EmitLine("    Header* h = (*mv).h_;");
        EmitLine("    uint8_t* base = reinterpret_cast<uint8_t*>(h);");
        EmitLine("    CyberProtoToPayload(p, h);");
        for (const FieldInfo& fi : info.fields) {
          if (!fi.variable) continue;
          const std::string name = fi.desc->name();
          if (fi.is_string || fi.is_bytes) {
            EmitLine("    if (!p." + name + "().empty()) {");
            EmitLine("      std::memcpy(base + h->" + OffsetMember(fi) + ", p." +
                     name + "().data(), p." + name + "().size());");
            EmitLine("    }");
          } else if (fi.is_message) {
            const MsgInfo& ti = infos_.at(fi.msg);
            EmitLine("    {");
            EmitLine("      const int n = p." + name + "_size();");
            EmitLine("      auto* dst = reinterpret_cast<" + ti.pod_qualified +
                     "::Element*>(base + h->" + OffsetMember(fi) + ");");
            EmitLine("      for (int i = 0; i < n; ++i) {");
            EmitLine("        " + ti.pod_qualified + "::CyberProtoToElement(p." +
                     name + "(i), &dst[i]);");
            EmitLine("      }");
            EmitLine("    }");
          } else if (fi.is_bool) {
            EmitLine("    {");
            EmitLine("      const int n = p." + name + "_size();");
            EmitLine("      auto* dst = reinterpret_cast<uint8_t*>(base + h->" +
                     OffsetMember(fi) + ");");
            EmitLine("      for (int i = 0; i < n; ++i) {");
            EmitLine("        dst[i] = p." + name + "(i) ? 1 : 0;");
            EmitLine("      }");
            EmitLine("    }");
          } else {
            EmitLine("    {");
            EmitLine("      auto* dst = reinterpret_cast<" + fi.elem_type +
                     "*>(base + h->" + OffsetMember(fi) + ");");
            EmitLine("      std::copy(p." + name + "().begin(), p." + name +
                     "().end(), dst);");
            EmitLine("    }");
          }
        }
        EmitLine("    return true;");
      }
      EmitLine("  }");
      EmitLine();
    }

    void EmitToProto(const MsgInfo& info) {
      EmitLine("  static bool ToProto(const View& view, Proto* out) {");
      if (info.fixed) {
        EmitLine("    if (out == nullptr || view.h_ == nullptr) return false;");
        EmitLine("    if (!CyberValidate(view.h_, view.cyber_len_))");
        EmitLine("      return false;");
        EmitLine("    out->Clear();");
        EmitLine("    CyberHeaderToProto(*view.h_, out);");
        EmitLine("    return true;");
      } else {
        EmitLine("    if (out == nullptr || view.h_ == nullptr) return false;");
        EmitLine("    if (!CyberValidate(view.h_, view.cyber_len_))");
        EmitLine("      return false;");
        EmitLine("    const Header* h = view.h_;");
        EmitLine("    out->Clear();");
        EmitLine("    CyberPayloadToProto(*h, out);");
        for (const FieldInfo& fi : info.fields) {
          if (!fi.variable) continue;
          const std::string name = fi.desc->name();
          if (fi.is_string || fi.is_bytes) {
            EmitLine("    {");
            EmitLine("      const auto span = view." + name + "();");
            EmitLine("      out->set_" + name +
                     "(span.data(), span.size());");
            EmitLine("    }");
          } else if (fi.is_message) {
            const MsgInfo& ti = infos_.at(fi.msg);
            EmitLine("    {");
            EmitLine("      const auto values = view." + name + "();");
            EmitLine("      out->mutable_" + name +
                     "()->Reserve(static_cast<int>(values.size()));");
            EmitLine("      for (const auto& e : values) {");
            EmitLine("        auto* p = out->add_" + name + "();");
            EmitLine("        " + ti.pod_qualified +
                     "::CyberElementToProto(e, p);");
            EmitLine("      }");
            EmitLine("    }");
          } else {
            EmitLine("    {");
            EmitLine("      const auto values = view." + name + "();");
            EmitLine("      out->mutable_" + name +
                     "()->Reserve(static_cast<int>(values.size()));");
            EmitLine("      for (const auto v : values) {");
            if (fi.is_bool) {
              EmitLine("        out->add_" + name + "(v != 0);");
            } else if (fi.is_enum) {
              const std::string etype =
                  ProtoQualified(fi.desc->enum_type());
              EmitLine("        out->add_" + name + "(static_cast<" + etype +
                       ">(v));");
            } else {
              EmitLine("        out->add_" + name + "(v);");
            }
            EmitLine("      }");
            EmitLine("    }");
          }
        }
        EmitLine("    return true;");
      }
      EmitLine("  }");
      EmitLine();
    }

    void EmitValidate(const MsgInfo& info) {
      EmitLine("  static bool CyberValidate(const Header* h, uint64_t len) {");
      EmitLine("    if (h == nullptr) return false;");
      if (info.fixed) {
        EmitLine("    if (len != sizeof(Header)) return false;");
        EmitLine("    if (reinterpret_cast<uintptr_t>(h) % alignof(Header) != 0)");
        EmitLine("      return false;");
        EmitLine("    if (h->cyber_magic != kMagic ||");
        EmitLine("        h->cyber_version != kVersion ||");
        EmitLine("        h->cyber_header_size != sizeof(Header) ||");
        EmitLine("        h->cyber_type_hash != kTypeHash ||");
        EmitLine("        h->cyber_total_size != len) return false;");
        EmitLine("    if (!CyberValidatePayload(*h)) return false;");
        EmitLine("    return true;");
      } else {
        EmitLine("    if (len < sizeof(Header) || len > " +
                 std::string(kHelperNs) + "::kMaxFrameBytes) return false;");
        EmitLine("    if (reinterpret_cast<uintptr_t>(h) % alignof(Header) != 0)");
        EmitLine("      return false;");
        EmitLine("    if (h->cyber_magic != kMagic ||");
        EmitLine("        h->cyber_version != kVersion ||");
        EmitLine("        h->cyber_header_size != sizeof(Header) ||");
        EmitLine("        h->cyber_type_hash != kTypeHash ||");
        EmitLine("        h->cyber_total_size != len) return false;");
        EmitLine("    uint64_t cursor = sizeof(Header);");
        EmitLine("    uint64_t aligned = 0;");
        EmitLine("    uint64_t bytes = 0;");
        for (const FieldInfo& fi : info.fields) {
          if (!fi.variable) continue;
          EmitLine("    {");
          EmitLine("      if (!" + std::string(kHelperNs) + "::AlignUp(cursor, " +
                   fi.elem_align + ", &aligned) || aligned > len)");
          EmitLine("        return false;");
          EmitLine("      cursor = aligned;");
          EmitLine("      if (h->" + OffsetMember(fi) + " != cursor) return false;");
          EmitLine("      if (!" + std::string(kHelperNs) + "::CheckedMul(" +
                   fi.elem_size + ", h->" + CountMember(fi) +
                   ", &bytes)) return false;");
          EmitLine("      if (bytes > len - cursor) return false;");
          EmitLine("      cursor += bytes;");
          EmitLine("    }");
        }
        EmitLine("    if (!" + std::string(kHelperNs) +
                 "::AlignUp(cursor, 8, &aligned) || aligned != len)");
        EmitLine("      return false;");
        EmitLine("    if (!CyberValidatePayload(*h)) return false;");
        struct LoopInfo {
          const FieldInfo* fi;
          bool bool_scalar;
        };
        std::vector<LoopInfo> loops;
        for (const FieldInfo& fi : info.fields) {
          if (!fi.variable) continue;
          if (fi.is_bool) {
            loops.push_back({&fi, true});
          } else if (fi.is_message && infos_.at(fi.msg).payload_has_checks) {
            loops.push_back({&fi, false});
          }
        }
        if (!loops.empty()) {
          EmitLine("    const uint8_t* base = reinterpret_cast<const uint8_t*>(h);");
          for (const LoopInfo& li : loops) {
            const FieldInfo& fi = *li.fi;
            if (li.bool_scalar) {
              EmitLine("    {");
              EmitLine("      const uint8_t* vals = base + h->" +
                       OffsetMember(fi) + ";");
              EmitLine("      for (uint64_t i = 0; i < h->" + CountMember(fi) +
                       "; ++i) {");
              EmitLine("        if (!" + std::string(kHelperNs) +
                       "::IsValidBool(vals[i])) return false;");
              EmitLine("      }");
              EmitLine("    }");
            } else {
              const MsgInfo& ti = infos_.at(fi.msg);
              EmitLine("    {");
              EmitLine("      const auto* elems = reinterpret_cast<const " +
                       ti.pod_qualified + "::Element*>(");
              EmitLine("          base + h->" + OffsetMember(fi) + ");");
              EmitLine("      for (uint64_t i = 0; i < h->" + CountMember(fi) +
                       "; ++i) {");
              EmitLine("        if (!" + ti.pod_qualified +
                       "::CyberValidatePayload(elems[i])) return false;");
              EmitLine("      }");
              EmitLine("    }");
            }
          }
        }
        EmitLine("    return true;");
      }
      EmitLine("  }");
      EmitLine();
    }

    void EmitFixedConverters(const MsgInfo& info) {
      (void)info;
      EmitLine("  static void CyberProtoToHeader(const Proto& p, Header* h) {");
      EmitLine("    CyberProtoToPayload(p, h);");
      EmitLine("  }");
      EmitLine();
      EmitLine("  static void CyberHeaderToProto(const Header& h, Proto* p) {");
      EmitLine("    CyberPayloadToProto(h, p);");
      EmitLine("  }");
      EmitLine();
      EmitLine("  static void CyberProtoToElement(const Proto& p, Element* e) {");
      EmitLine("    CyberProtoToPayload(p, e);");
      EmitLine("  }");
      EmitLine();
      EmitLine("  static void CyberElementToProto(const Element& e, Proto* p) {");
      EmitLine("    CyberPayloadToProto(e, p);");
      EmitLine("  }");
      EmitLine();
    }

    const FileDescriptor* file_;
    std::string* error_;
    std::map<const Descriptor*, MsgInfo> infos_;
    std::set<const Descriptor*> visiting_;
    std::map<const Descriptor*, std::string> canonical_cache_;
    std::map<const Descriptor*, std::string> element_canonical_cache_;
    std::map<std::string, std::string> pod_registry_;
    std::string content_;
  };
};

}  // namespace

int main(int argc, char* argv[]) {
  CyberGenerator generator;
  return google::protobuf::compiler::PluginMain(argc, argv, &generator);
}
