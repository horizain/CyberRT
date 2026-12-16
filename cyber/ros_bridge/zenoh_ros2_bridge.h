/******************************************************************************
 * Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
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

#ifndef CYBER_ROS_BRIDGE_ZENOH_ROS2_BRIDGE_H_
#define CYBER_ROS_BRIDGE_ZENOH_ROS2_BRIDGE_H_

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "cyber/common/global_data.h"
#include "cyber/message/raw_message.h"
#include "cyber/node/reader.h"
#include "cyber/node/writer.h"
#include "cyber/proto/role_attributes.pb.h"
#include "cyber/ros_bridge/cdr_codec.h"
#include "cyber/ros_bridge/jazzy_converters.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace ros_bridge {

struct BridgeStats {
  uint64_t rx_count = 0;
  uint64_t tx_count = 0;
  uint64_t decode_errors = 0;
};

/**
 * @brief Zero-DDS bidirectional bridge between CyberRT channels (routed via
 *        HybridTransportRouter, e.g. local iceoryx2 SHM) and ROS 2 Jazzy
 *        rmw_zenoh_cpp key expressions (XCDR1 Little-Endian over Zenoh).
 */
class ZenohRos2Bridge {
 public:
  explicit ZenohRos2Bridge(
      std::shared_ptr<transport::ITransportBackend> zenoh_backend,
      uint32_t ros_domain_id = 0,
      std::string type_hash = "TypeHashNotSupported")
      : zenoh_(std::move(zenoh_backend)),
        domain_id_(ros_domain_id),
        type_hash_(std::move(type_hash)),
        state_(std::make_shared<SharedState>()) {}

  ~ZenohRos2Bridge() { Stop(); }

  ZenohRos2Bridge(const ZenohRos2Bridge&) = delete;
  ZenohRos2Bridge& operator=(const ZenohRos2Bridge&) = delete;

  // ROS 2 LaserScan (CDR over Zenoh) -> CyberRT PointCloud (Protobuf)
  bool AddLaserScanRosToCyber(const std::string& ros2_topic,
                              const std::string& cyber_channel) {
    const std::string key = MakeRmwZenohKeyExpr(
        domain_id_, ros2_topic, kDdsTypeLaserScan, type_hash_);
    if (!zenoh_ || key.empty() || cyber_channel.empty()) return false;
    if (!ReserveZenohKey(key)) return false;

    auto writer = std::make_shared<Writer<apollo::drivers::PointCloud>>(
        MakeAttr("zenoh_bridge_scan_pub", cyber_channel));
    if (!writer->Init()) {
      ReleaseZenohKey(key);
      return false;
    }

    auto st = state_;
    auto cb = [st, writer](const void* data, size_t size,
                           const transport::MessageInfo&) {
      CallbackGuard guard(st);
      if (!guard.active()) return;
      st->rx_count.fetch_add(1, std::memory_order_relaxed);
      Ros2LaserScanView scan;
      if (!DecodeLaserScanCdr(static_cast<const uint8_t*>(data), size, &scan)) {
        st->decode_errors.fetch_add(1, std::memory_order_relaxed);
        return;
      }
      auto out = std::make_shared<apollo::drivers::PointCloud>();
      LaserScanToCyberPointCloud(scan, out.get());
      if (writer->Write(out)) {
        st->tx_count.fetch_add(1, std::memory_order_relaxed);
      }
    };

    if (!zenoh_->Subscribe(key, std::move(cb))) {
      writer->Shutdown();
      ReleaseZenohKey(key);
      return false;
    }

    return CommitZenohRoute(key, [writer]() { writer->Shutdown(); });
  }

  // CyberRT PointCloud (Protobuf) -> ROS 2 PointCloud2 (CDR over Zenoh)
  bool AddPointCloudCyberToRos(const std::string& cyber_channel,
                               const std::string& ros2_topic) {
    const std::string key = MakeRmwZenohKeyExpr(
        domain_id_, ros2_topic, kDdsTypePointCloud2, type_hash_);
    if (!zenoh_ || key.empty() || cyber_channel.empty()) return false;
    if (IsStopping()) return false;

    auto st = state_;
    auto zen = zenoh_;
    auto reader = std::make_shared<Reader<apollo::drivers::PointCloud>>(
        MakeAttr("zenoh_bridge_pc_sub", cyber_channel),
        [st, zen, key](const std::shared_ptr<apollo::drivers::PointCloud>& msg) {
          CallbackGuard guard(st);
          if (!guard.active() || !msg) return;
          st->rx_count.fetch_add(1, std::memory_order_relaxed);
          Ros2PointCloud2View view;
          CyberPointCloudToRos2(*msg, &view);
          auto cdr = EncodePointCloud2Cdr(view);
          transport::MessageInfo info;
          if (zen->Publish(key, cdr.data(), cdr.size(), info)) {
            st->tx_count.fetch_add(1, std::memory_order_relaxed);
          }
        });
    if (!reader->Init()) return false;

    return CommitReaderRoute([reader]() { reader->Shutdown(); });
  }

  // CyberRT LocalizationEstimate -> ROS 2 Odometry (CDR over Zenoh)
  bool AddOdometryCyberToRos(const std::string& cyber_channel,
                             const std::string& ros2_topic,
                             const std::string& child_frame = "base_link") {
    const std::string key = MakeRmwZenohKeyExpr(
        domain_id_, ros2_topic, kDdsTypeOdometry, type_hash_);
    if (!zenoh_ || key.empty() || cyber_channel.empty()) return false;
    if (IsStopping()) return false;

    auto st = state_;
    auto zen = zenoh_;
    auto reader =
        std::make_shared<Reader<apollo::localization::LocalizationEstimate>>(
            MakeAttr("zenoh_bridge_odom_sub", cyber_channel),
            [st, zen, key, child_frame](
                const std::shared_ptr<
                    apollo::localization::LocalizationEstimate>& msg) {
              CallbackGuard guard(st);
              if (!guard.active() || !msg) return;
              st->rx_count.fetch_add(1, std::memory_order_relaxed);
              Ros2OdometryView view;
              CyberLocalizationToRos2Odometry(*msg, &view, child_frame);
              auto cdr = EncodeOdometryCdr(view);
              transport::MessageInfo info;
              if (zen->Publish(key, cdr.data(), cdr.size(), info)) {
                st->tx_count.fetch_add(1, std::memory_order_relaxed);
              }
            });
    if (!reader->Init()) return false;

    return CommitReaderRoute([reader]() { reader->Shutdown(); });
  }

  // ROS 2 Odometry (CDR over Zenoh) -> CyberRT LocalizationEstimate
  bool AddOdometryRosToCyber(const std::string& ros2_topic,
                             const std::string& cyber_channel) {
    const std::string key = MakeRmwZenohKeyExpr(
        domain_id_, ros2_topic, kDdsTypeOdometry, type_hash_);
    if (!zenoh_ || key.empty() || cyber_channel.empty()) return false;
    if (!ReserveZenohKey(key)) return false;

    auto writer =
        std::make_shared<Writer<apollo::localization::LocalizationEstimate>>(
            MakeAttr("zenoh_bridge_odom_pub", cyber_channel));
    if (!writer->Init()) {
      ReleaseZenohKey(key);
      return false;
    }

    auto st = state_;
    auto cb = [st, writer](const void* data, size_t size,
                           const transport::MessageInfo&) {
      CallbackGuard guard(st);
      if (!guard.active()) return;
      st->rx_count.fetch_add(1, std::memory_order_relaxed);
      Ros2OdometryView view;
      if (!DecodeOdometryCdr(static_cast<const uint8_t*>(data), size, &view)) {
        st->decode_errors.fetch_add(1, std::memory_order_relaxed);
        return;
      }
      auto out = std::make_shared<apollo::localization::LocalizationEstimate>();
      Ros2OdometryToCyberLocalization(view, out.get());
      if (writer->Write(out)) {
        st->tx_count.fetch_add(1, std::memory_order_relaxed);
      }
    };

    if (!zenoh_->Subscribe(key, std::move(cb))) {
      writer->Shutdown();
      ReleaseZenohKey(key);
      return false;
    }

    return CommitZenohRoute(key, [writer]() { writer->Shutdown(); });
  }

  // CyberRT TransformStampeds -> ROS 2 TFMessage (CDR over Zenoh)
  bool AddTFCyberToRos(const std::string& cyber_channel,
                       const std::string& ros2_topic = "/tf") {
    const std::string key = MakeRmwZenohKeyExpr(
        domain_id_, ros2_topic, kDdsTypeTFMessage, type_hash_);
    if (!zenoh_ || key.empty() || cyber_channel.empty()) return false;
    if (IsStopping()) return false;

    auto st = state_;
    auto zen = zenoh_;
    auto reader = std::make_shared<Reader<apollo::transform::TransformStampeds>>(
        MakeAttr("zenoh_bridge_tf_sub", cyber_channel),
        [st, zen, key](
            const std::shared_ptr<apollo::transform::TransformStampeds>& msg) {
          CallbackGuard guard(st);
          if (!guard.active() || !msg) return;
          st->rx_count.fetch_add(1, std::memory_order_relaxed);
          Ros2TFMessageView view;
          CyberTransformToRos2TF(*msg, &view);
          auto cdr = EncodeTFMessageCdr(view);
          transport::MessageInfo info;
          if (zen->Publish(key, cdr.data(), cdr.size(), info)) {
            st->tx_count.fetch_add(1, std::memory_order_relaxed);
          }
        });
    if (!reader->Init()) return false;

    return CommitReaderRoute([reader]() { reader->Shutdown(); });
  }

  // ROS 2 Twist (/cmd_vel, CDR over Zenoh) -> CyberRT RawMessage (48B packed
  // little-endian 6x double: lx, ly, lz, ax, ay, az)
  bool AddTwistRosToCyber(const std::string& ros2_topic,
                          const std::string& cyber_channel) {
    const std::string key = MakeRmwZenohKeyExpr(
        domain_id_, ros2_topic, kDdsTypeTwist, type_hash_);
    if (!zenoh_ || key.empty() || cyber_channel.empty()) return false;
    if (!ReserveZenohKey(key)) return false;

    auto writer = std::make_shared<Writer<message::RawMessage>>(
        MakeAttr("zenoh_bridge_twist_pub", cyber_channel));
    if (!writer->Init()) {
      ReleaseZenohKey(key);
      return false;
    }

    auto st = state_;
    auto cb = [st, writer](const void* data, size_t size,
                           const transport::MessageInfo&) {
      CallbackGuard guard(st);
      if (!guard.active()) return;
      st->rx_count.fetch_add(1, std::memory_order_relaxed);
      Ros2TwistView tw;
      if (!DecodeTwistCdr(static_cast<const uint8_t*>(data), size, &tw)) {
        st->decode_errors.fetch_add(1, std::memory_order_relaxed);
        return;
      }
      const double packed[6] = {tw.linear_x,  tw.linear_y,  tw.linear_z,
                                tw.angular_x, tw.angular_y, tw.angular_z};
      auto buf = writer->LoanRaw(sizeof(packed));
      bool ok = false;
      if (buf.valid() && buf.data() != nullptr &&
          buf.capacity() >= sizeof(packed) && buf.resize(sizeof(packed))) {
        std::memcpy(buf.data(), packed, sizeof(packed));
        ok = writer->WriteLoaned(std::move(buf));
      } else {
        auto raw = std::make_shared<message::RawMessage>(
            std::string(reinterpret_cast<const char*>(packed), sizeof(packed)));
        ok = writer->Write(raw);
      }
      if (ok) {
        st->tx_count.fetch_add(1, std::memory_order_relaxed);
      }
    };

    if (!zenoh_->Subscribe(key, std::move(cb))) {
      writer->Shutdown();
      ReleaseZenohKey(key);
      return false;
    }

    return CommitZenohRoute(key, [writer]() { writer->Shutdown(); });
  }

  void Stop() {
    const auto self = std::this_thread::get_id();
    bool is_owner = false;
    {
      std::unique_lock<std::mutex> lk(state_->mtx);
      state_->stopping = true;
      if (!state_->teardown_started) {
        state_->teardown_started = true;
        is_owner = true;
      } else {
        auto it = state_->active_threads.find(self);
        const int self_count = (it != state_->active_threads.end()) ? it->second : 0;
        if (self_count == 0) {
          state_->cv.wait(lk, [this]() { return state_->teardown_done; });
        }
        return;
      }
    }

    std::unordered_set<std::string> subs;
    std::vector<std::function<void()>> reader_cleanups;
    std::vector<std::function<void()>> writer_cleanups;
    {
      std::lock_guard<std::mutex> lk(routes_mtx_);
      subs.swap(zenoh_subs_);
      reader_cleanups.swap(reader_cleanups_);
      writer_cleanups.swap(writer_cleanups_);
    }

    // 1. Stop all inputs first (Zenoh subscriptions and CyberRT Readers).
    if (zenoh_) {
      for (const auto& k : subs) {
        zenoh_->Unsubscribe(k);
      }
    }
    for (auto& fn : reader_cleanups) {
      fn();
    }

    // 2. Drain all in-flight callbacks on other threads (avoiding reentrant deadlock).
    {
      std::unique_lock<std::mutex> lk(state_->mtx);
      state_->cv.wait(lk, [this, self]() {
        auto it = state_->active_threads.find(self);
        const int self_count = (it != state_->active_threads.end()) ? it->second : 0;
        return state_->in_flight <= self_count;
      });
    }

    // 3. Now safe to shut down output Writers with zero in-flight callbacks.
    for (auto& fn : writer_cleanups) {
      fn();
    }

    if (is_owner) {
      std::lock_guard<std::mutex> lk(state_->mtx);
      state_->teardown_done = true;
      state_->cv.notify_all();
    }
  }

  BridgeStats GetStats() const {
    BridgeStats s;
    s.rx_count = state_->rx_count.load(std::memory_order_relaxed);
    s.tx_count = state_->tx_count.load(std::memory_order_relaxed);
    s.decode_errors = state_->decode_errors.load(std::memory_order_relaxed);
    return s;
  }

 private:
  struct SharedState {
    std::mutex mtx;
    std::condition_variable cv;
    bool stopping = false;
    bool teardown_started = false;
    bool teardown_done = false;
    int in_flight = 0;
    std::unordered_map<std::thread::id, int> active_threads;
    std::atomic<uint64_t> rx_count{0};
    std::atomic<uint64_t> tx_count{0};
    std::atomic<uint64_t> decode_errors{0};
  };

  class CallbackGuard {
   public:
    explicit CallbackGuard(std::shared_ptr<SharedState> st)
        : st_(std::move(st)), tid_(std::this_thread::get_id()) {
      std::lock_guard<std::mutex> lk(st_->mtx);
      if (!st_->stopping) {
        ++st_->in_flight;
        ++st_->active_threads[tid_];
        active_ = true;
      }
    }
    ~CallbackGuard() {
      if (!active_) return;
      std::lock_guard<std::mutex> lk(st_->mtx);
      --st_->in_flight;
      auto it = st_->active_threads.find(tid_);
      if (it != st_->active_threads.end()) {
        if (--it->second <= 0) {
          st_->active_threads.erase(it);
        }
      }
      if (st_->stopping) {
        st_->cv.notify_all();
      }
    }
    bool active() const { return active_; }

   private:
    std::shared_ptr<SharedState> st_;
    std::thread::id tid_;
    bool active_ = false;
  };

  bool IsStopping() const {
    std::lock_guard<std::mutex> lk(state_->mtx);
    return state_->stopping;
  }

  bool ReserveZenohKey(const std::string& key) {
    std::lock_guard<std::mutex> rlk(routes_mtx_);
    {
      std::lock_guard<std::mutex> slk(state_->mtx);
      if (state_->stopping) return false;
    }
    if (zenoh_subs_.count(key) > 0 || pending_zenoh_keys_.count(key) > 0) {
      return false;
    }
    pending_zenoh_keys_.insert(key);
    return true;
  }

  void ReleaseZenohKey(const std::string& key) {
    std::lock_guard<std::mutex> rlk(routes_mtx_);
    pending_zenoh_keys_.erase(key);
  }

  bool CommitZenohRoute(const std::string& key,
                        std::function<void()> writer_cleanup) {
    bool aborted = false;
    {
      std::lock_guard<std::mutex> rlk(routes_mtx_);
      pending_zenoh_keys_.erase(key);
      std::lock_guard<std::mutex> slk(state_->mtx);
      if (state_->stopping) {
        aborted = true;
      } else {
        zenoh_subs_.insert(key);
        writer_cleanups_.push_back(std::move(writer_cleanup));
      }
    }
    if (aborted) {
      zenoh_->Unsubscribe(key);
      writer_cleanup();
      return false;
    }
    return true;
  }

  bool CommitReaderRoute(std::function<void()> reader_cleanup) {
    bool aborted = false;
    {
      std::lock_guard<std::mutex> rlk(routes_mtx_);
      std::lock_guard<std::mutex> slk(state_->mtx);
      if (state_->stopping) {
        aborted = true;
      } else {
        reader_cleanups_.push_back(std::move(reader_cleanup));
      }
    }
    if (aborted) {
      reader_cleanup();
      return false;
    }
    return true;
  }

  static proto::RoleAttributes MakeAttr(const std::string& node_name,
                                        const std::string& channel_name) {
    proto::RoleAttributes attr;
    attr.set_node_name(node_name);
    attr.set_channel_name(channel_name);
    attr.set_channel_id(common::GlobalData::RegisterChannel(channel_name));
    attr.mutable_qos_profile()->set_depth(64);
    return attr;
  }

  std::shared_ptr<transport::ITransportBackend> zenoh_;
  uint32_t domain_id_ = 0;
  std::string type_hash_;
  std::shared_ptr<SharedState> state_;
  std::mutex routes_mtx_;
  std::unordered_set<std::string> zenoh_subs_;
  std::unordered_set<std::string> pending_zenoh_keys_;
  std::vector<std::function<void()>> reader_cleanups_;
  std::vector<std::function<void()>> writer_cleanups_;
};

}  // namespace ros_bridge
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_ROS_BRIDGE_ZENOH_ROS2_BRIDGE_H_
