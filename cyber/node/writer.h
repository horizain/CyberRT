/******************************************************************************
 * Copyright 2018 The Apollo Authors. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *****************************************************************************/

#ifndef CYBER_NODE_WRITER_H_
#define CYBER_NODE_WRITER_H_

#include <atomic>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "cyber/proto/topology_change.pb.h"

#include "cyber/common/log.h"
#include "cyber/message/message_traits.h"
#include "cyber/message/pod_schema.h"
#include "cyber/message/pod_traits.h"
#include "cyber/node/writer_base.h"
#include "cyber/service_discovery/topology_manager.h"
#include "cyber/time/time.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/backend/transport_qos_proto.h"
#include "cyber/transport/common/identity.h"
#include "cyber/transport/transport.h"

namespace apollo {
namespace cyber {

template <typename MessageT>
class Writer : public WriterBase {
 public:
  using TransmitterPtr = std::shared_ptr<transport::Transmitter<MessageT>>;
  using ChangeConnection =
      typename service_discovery::Manager::ChangeConnection;

  explicit Writer(const proto::RoleAttributes& role_attr);
  virtual ~Writer();

  bool Init() override;
  void Shutdown() override;

  virtual bool Write(const MessageT& msg);
  virtual bool Write(const std::shared_ptr<MessageT>& msg_ptr);

  bool SupportsZeroCopyLoan() const;
  // Initialization only. Borrow and touch one maximum-sized native sample,
  // then return it without sending a message or advancing the sequence.
  // This does not guarantee peer discovery, pool residency or future loans.
  bool PrepareLoan(size_t max_bytes);
  transport::LoanedBuffer LoanRaw(size_t size);
  bool WriteLoaned(transport::LoanedBuffer&& buffer);

  message::LoanedPod<MessageT> LoanPod()
    requires message::IsPodMessageV<MessageT>;

  bool WriteLoaned(message::LoanedPod<MessageT>&& pod)
    requires message::IsPodMessageV<MessageT>;

  std::string ActiveBackendName() const;

  bool HasReader() override;
  void GetReaders(std::vector<proto::RoleAttributes>* readers) override;
  std::shared_ptr<MessageT> AcquireMessage();

 private:
  bool WriteToPlugin(const transport::TransportBackendPtr& backend,
                     const transport::PublisherHandlePtr& pub_handle,
                     const MessageT& msg);
  void JoinTheTopology();
  void LeaveTheTopology(service_discovery::ChannelManagerPtr manager);
  void OnChannelChange(const proto::ChangeMsg& change_msg);

  TransmitterPtr transmitter_;
  transport::TransportBackendPtr plugin_backend_;
  transport::PublisherHandlePtr plugin_pub_handle_;
  bool plugin_pub_configured_ = false;
  transport::Identity plugin_sender_id_;
  std::atomic<uint64_t> plugin_seq_num_{1};

  ChangeConnection change_conn_;
  service_discovery::ChannelManagerPtr channel_manager_;
};

template <typename MessageT>
Writer<MessageT>::Writer(const proto::RoleAttributes& role_attr)
    : WriterBase(role_attr),
      transmitter_(nullptr),
      plugin_backend_(nullptr),
      channel_manager_(nullptr) {}

template <typename MessageT>
Writer<MessageT>::~Writer() {
  Shutdown();
}

template <typename MessageT>
bool Writer<MessageT>::Init() {
  if (WriterBase::IsInit()) {
    return true;
  }

  transport::HybridTransportRouter::Global()->EnsureEnvLoaded();
  auto routed_backend =
      transport::HybridTransportRouter::Global()->ResolveBackend(
          role_attr_.channel_name());
  if (routed_backend != nullptr) {
    if constexpr (!message::HasSerializer<MessageT>::value &&
                  !message::IsPodMessageV<MessageT>) {
      AWARN << "Channel '" << role_attr_.channel_name()
            << "' routed to plugin backend '" << routed_backend->Name()
            << "' but MessageT has no serializer; falling back to CyberRT "
               "default transport";
    } else {
      transport::TransportBackendPtr schema_backend;
      {
        std::lock_guard<std::mutex> g(lock_);
        if (init_) {
          return true;
        }
        plugin_backend_ = std::move(routed_backend);
        this->role_attr_.set_id(plugin_sender_id_.HashValue());
        auto qos = transport::TransportQosFromProto(role_attr_.qos_profile());
        plugin_pub_configured_ =
            transport::HybridTransportRouter::Global()->ConfigurePublisher(
                role_attr_.channel_name(), qos, plugin_backend_);
        plugin_pub_handle_ =
            transport::HybridTransportRouter::Global()->CreatePublisherHandle(
                plugin_backend_, role_attr_.channel_name());
        schema_backend = plugin_backend_;
        init_ = true;
      }
      if constexpr (message::IsPodMessageV<MessageT>) {
        message::RegisterPodTypeSchema<MessageT>(schema_backend);
      }
      return true;
    }
  }

  {
    std::lock_guard<std::mutex> g(lock_);
    if (init_) {
      return true;
    }
    transmitter_ =
        transport::Transport::Instance()->CreateTransmitter<MessageT>(
            role_attr_);
    if (transmitter_ == nullptr) {
      return false;
    }
    this->role_attr_.set_id(transmitter_->id().HashValue());
    channel_manager_ =
        service_discovery::TopologyManager::Instance()->channel_manager();
    init_ = true;
  }
  if constexpr (message::IsPodMessageV<MessageT>) {
    message::RegisterPodTypeSchema<MessageT>(nullptr);
  }
  JoinTheTopology();
  return true;
}

template <typename MessageT>
void Writer<MessageT>::Shutdown() {
  transport::TransportBackendPtr plugin_to_release;
  transport::PublisherHandlePtr pub_handle_to_release;
  bool was_configured = false;
  TransmitterPtr transmitter_to_release;
  service_discovery::ChannelManagerPtr manager_to_leave;
  {
    std::lock_guard<std::mutex> g(lock_);
    if (!init_) {
      return;
    }
    init_ = false;
    plugin_to_release = std::move(plugin_backend_);
    pub_handle_to_release = std::move(plugin_pub_handle_);
    was_configured = plugin_pub_configured_;
    plugin_pub_configured_ = false;
    transmitter_to_release = std::move(transmitter_);
    manager_to_leave = std::move(channel_manager_);
  }
  pub_handle_to_release.reset();
  if (plugin_to_release != nullptr && was_configured) {
    transport::HybridTransportRouter::Global()->ReleasePublisher(
        role_attr_.channel_name(), plugin_to_release);
  }
  if (manager_to_leave != nullptr) {
    LeaveTheTopology(std::move(manager_to_leave));
  }
}

template <typename MessageT>
bool Writer<MessageT>::WriteToPlugin(
    const transport::TransportBackendPtr& backend,
    const transport::PublisherHandlePtr& pub_handle, const MessageT& msg) {
  transport::MessageInfo info(
      plugin_sender_id_,
      plugin_seq_num_.fetch_add(1, std::memory_order_relaxed),
      transport::Identity(false));
  info.set_send_time(Time::Now().ToNanosecond());
  const std::string& channel = role_attr_.channel_name();
  auto* router = transport::HybridTransportRouter::Global();
  const bool use_zero_copy =
      pub_handle ? pub_handle->SupportsZeroCopyLoan()
                 : backend->SupportsZeroCopyLoan();
  if constexpr (message::IsPodMessageV<MessageT>) {
    const size_t alloc_size = message::PodWireAllocSize<MessageT>();
    if (use_zero_copy) {
      auto buf = pub_handle ? pub_handle->Loan(alloc_size)
                            : backend->Loan(channel, alloc_size);
      if (buf.valid() && buf.data() != nullptr && buf.capacity() >= alloc_size &&
          (buf.size() >= alloc_size || buf.resize(alloc_size)) &&
          message::WritePodInBuffer<MessageT>(buf.data(), buf.size(), msg)) {
        return router->PublishLoanedWithHandle(backend, pub_handle, channel,
                                               std::move(buf), info);
      }
    }
    std::vector<uint8_t> framed(alloc_size);
    if (!message::WritePodInBuffer<MessageT>(framed.data(), framed.size(),
                                             msg)) {
      return false;
    }
    return router->PublishWithHandle(backend, pub_handle, channel,
                                     framed.data(), framed.size(), info);
  } else {
    if (use_zero_copy) {
      const int byte_size = message::ByteSize(msg);
      if (byte_size > 0) {
        auto buf = pub_handle
                       ? pub_handle->Loan(static_cast<size_t>(byte_size))
                       : backend->Loan(channel, static_cast<size_t>(byte_size));
        if (buf.valid() && buf.data() != nullptr &&
            buf.capacity() >= static_cast<size_t>(byte_size) &&
            buf.resize(static_cast<size_t>(byte_size)) &&
            message::SerializeToArray(msg, buf.data(), byte_size)) {
          return router->PublishLoanedWithHandle(backend, pub_handle, channel,
                                                 std::move(buf), info);
        }
      }
    }
    std::string serialized;
    if (!message::SerializeToString(msg, &serialized)) {
      return false;
    }
    return router->PublishWithHandle(backend, pub_handle, channel,
                                     serialized.data(), serialized.size(),
                                     info);
  }
}

template <typename MessageT>
bool Writer<MessageT>::Write(const MessageT& msg) {
  transport::TransportBackendPtr backend;
  transport::PublisherHandlePtr pub_handle;
  TransmitterPtr transmitter;
  {
    std::lock_guard<std::mutex> g(lock_);
    if (!init_) {
      return false;
    }
    backend = plugin_backend_;
    pub_handle = plugin_pub_handle_;
    transmitter = transmitter_;
  }
  if (backend != nullptr) {
    return WriteToPlugin(backend, pub_handle, msg);
  }
  if (transmitter == nullptr) {
    return false;
  }
  auto msg_ptr = std::make_shared<MessageT>(msg);
  return transmitter->Transmit(msg_ptr);
}

template <typename MessageT>
bool Writer<MessageT>::Write(const std::shared_ptr<MessageT>& msg_ptr) {
  RETURN_VAL_IF_NULL(msg_ptr, false);
  transport::TransportBackendPtr backend;
  transport::PublisherHandlePtr pub_handle;
  TransmitterPtr transmitter;
  {
    std::lock_guard<std::mutex> g(lock_);
    if (!init_) {
      return false;
    }
    backend = plugin_backend_;
    pub_handle = plugin_pub_handle_;
    transmitter = transmitter_;
  }
  if (backend != nullptr) {
    return WriteToPlugin(backend, pub_handle, *msg_ptr);
  }
  return transmitter != nullptr && transmitter->Transmit(msg_ptr);
}

template <typename MessageT>
bool Writer<MessageT>::SupportsZeroCopyLoan() const {
  transport::TransportBackendPtr backend;
  transport::PublisherHandlePtr pub_handle;
  {
    std::lock_guard<std::mutex> g(lock_);
    if (!init_) {
      return false;
    }
    backend = plugin_backend_;
    pub_handle = plugin_pub_handle_;
  }
  if (pub_handle != nullptr) {
    return pub_handle->SupportsZeroCopyLoan();
  }
  return backend != nullptr && backend->SupportsZeroCopyLoan();
}

template <typename MessageT>
bool Writer<MessageT>::PrepareLoan(size_t max_bytes) {
  if (max_bytes == 0 || !SupportsZeroCopyLoan()) {
    return false;
  }
  auto sample = LoanRaw(max_bytes);
  if (!sample.valid() || !sample.is_zero_copy() ||
      sample.size() < max_bytes || sample.capacity() < max_bytes) {
    return false;
  }
  std::memset(sample.data(), 0, max_bytes);
  return true;
}

template <typename MessageT>
transport::LoanedBuffer Writer<MessageT>::LoanRaw(size_t size) {
  transport::TransportBackendPtr backend;
  transport::PublisherHandlePtr pub_handle;
  {
    std::lock_guard<std::mutex> g(lock_);
    if (!init_) {
      return transport::LoanedBuffer{};
    }
    backend = plugin_backend_;
    pub_handle = plugin_pub_handle_;
  }
  if (pub_handle != nullptr) {
    return pub_handle->Loan(size);
  }
  if (!backend) {
    return transport::LoanedBuffer{};
  }
  return backend->Loan(role_attr_.channel_name(), size);
}

template <typename MessageT>
bool Writer<MessageT>::WriteLoaned(transport::LoanedBuffer&& buffer) {
  transport::TransportBackendPtr backend;
  transport::PublisherHandlePtr pub_handle;
  {
    std::lock_guard<std::mutex> g(lock_);
    if (init_) {
      backend = plugin_backend_;
      pub_handle = plugin_pub_handle_;
    }
  }
  if (!backend) {
    buffer.reset();
    return false;
  }
  transport::MessageInfo info(
      plugin_sender_id_,
      plugin_seq_num_.fetch_add(1, std::memory_order_relaxed),
      transport::Identity(false));
  info.set_send_time(Time::Now().ToNanosecond());
  return transport::HybridTransportRouter::Global()->PublishLoanedWithHandle(
      backend, pub_handle, role_attr_.channel_name(), std::move(buffer), info);
}

template <typename MessageT>
message::LoanedPod<MessageT> Writer<MessageT>::LoanPod()
  requires message::IsPodMessageV<MessageT>
{
  const size_t alloc_size = message::PodWireAllocSize<MessageT>();
  auto buf = LoanRaw(alloc_size);
  if (!buf.valid() || buf.data() == nullptr || buf.capacity() < alloc_size) {
    return message::LoanedPod<MessageT>{};
  }
  if (buf.size() < alloc_size && !buf.resize(alloc_size)) {
    return message::LoanedPod<MessageT>{};
  }
  MessageT* ptr = message::InitPodInBuffer<MessageT>(buf.data(), buf.size());
  if (ptr == nullptr) {
    return message::LoanedPod<MessageT>{};
  }
  return message::LoanedPod<MessageT>(std::move(buf), ptr);
}

template <typename MessageT>
bool Writer<MessageT>::WriteLoaned(message::LoanedPod<MessageT>&& pod)
  requires message::IsPodMessageV<MessageT>
{
  if (!pod.valid()) {
    pod.reset();
    return false;
  }
  return WriteLoaned(pod.ReleaseBuffer());
}

template <typename MessageT>
std::string Writer<MessageT>::ActiveBackendName() const {
  transport::TransportBackendPtr backend;
  {
    std::lock_guard<std::mutex> g(lock_);
    backend = plugin_backend_;
  }
  return backend != nullptr ? backend->Name() : "cyber_default";
}

template <typename MessageT>
void Writer<MessageT>::JoinTheTopology() {
  change_conn_ = channel_manager_->AddChangeListener(std::bind(
      &Writer<MessageT>::OnChannelChange, this, std::placeholders::_1));

  const std::string& channel_name = this->role_attr_.channel_name();
  std::vector<proto::RoleAttributes> readers;
  channel_manager_->GetReadersOfChannel(channel_name, &readers);
  for (auto& reader : readers) {
    transmitter_->Enable(reader);
  }

  channel_manager_->Join(this->role_attr_, proto::RoleType::ROLE_WRITER,
                         message::HasSerializer<MessageT>::value);
}

template <typename MessageT>
void Writer<MessageT>::LeaveTheTopology(
    service_discovery::ChannelManagerPtr manager) {
  if (!manager) {
    return;
  }
  manager->RemoveChangeListener(change_conn_);
  manager->Leave(this->role_attr_, proto::RoleType::ROLE_WRITER);
}

template <typename MessageT>
void Writer<MessageT>::OnChannelChange(const proto::ChangeMsg& change_msg) {
  if (change_msg.role_type() != proto::RoleType::ROLE_READER) {
    return;
  }

  auto& reader_attr = change_msg.role_attr();
  if (reader_attr.channel_name() != this->role_attr_.channel_name()) {
    return;
  }

  TransmitterPtr transmitter;
  {
    std::lock_guard<std::mutex> g(lock_);
    transmitter = transmitter_;
  }
  if (!transmitter) {
    return;
  }

  auto operate_type = change_msg.operate_type();
  if (operate_type == proto::OperateType::OPT_JOIN) {
    transmitter->Enable(reader_attr);
  } else {
    transmitter->Disable(reader_attr);
  }
}

template <typename MessageT>
bool Writer<MessageT>::HasReader() {
  service_discovery::ChannelManagerPtr manager;
  {
    std::lock_guard<std::mutex> g(lock_);
    if (!init_) {
      return false;
    }
    manager = channel_manager_;
  }
  return manager != nullptr && manager->HasReader(role_attr_.channel_name());
}

template <typename MessageT>
void Writer<MessageT>::GetReaders(std::vector<proto::RoleAttributes>* readers) {
  if (readers == nullptr) {
    return;
  }
  service_discovery::ChannelManagerPtr manager;
  {
    std::lock_guard<std::mutex> g(lock_);
    if (!init_) {
      return;
    }
    manager = channel_manager_;
  }
  if (manager != nullptr) {
    manager->GetReadersOfChannel(role_attr_.channel_name(), readers);
  }
}

template <typename MessageT>
std::shared_ptr<MessageT> Writer<MessageT>::AcquireMessage() {
  TransmitterPtr transmitter;
  {
    std::lock_guard<std::mutex> g(lock_);
    if (!init_) {
      AERROR << "Please Acquire message after init writer!";
      return std::make_shared<MessageT>();
    }
    transmitter = transmitter_;
  }

  if (transmitter == nullptr) {
    return std::make_shared<MessageT>();
  }

  std::shared_ptr<MessageT> m(nullptr);
  if (transmitter->AcquireMessage(m)) {
    return m;
  }
  return std::make_shared<MessageT>();
}

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_NODE_WRITER_H_
