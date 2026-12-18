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

#ifndef CYBER_COMPONENT_COMPONENT_H_
#define CYBER_COMPONENT_COMPONENT_H_

#include <memory>
#include <utility>
#include <vector>

#include "cyber/base/macros.h"
#include "cyber/blocker/blocker_manager.h"
#include "cyber/common/global_data.h"
#include "cyber/common/types.h"
#include "cyber/common/util.h"
#include "cyber/component/component_base.h"
#include "cyber/croutine/routine_factory.h"
#include "cyber/data/data_visitor.h"
#include "cyber/scheduler/scheduler.h"
#include "cyber/statistics/statistics.h"
#include "cyber/time/time.h"
#include "cyber/transport/backend/subscription_delivery.h"

namespace apollo {
namespace cyber {

using apollo::cyber::common::GlobalData;
using apollo::cyber::proto::RoleAttributes;

inline transport::DeliveryOptions MakeComponentReaderDelivery(
    const proto::ReaderOption& option, bool primary, bool is_reality_mode) {
  if (!is_reality_mode) {
    return transport::DeliveryOptions{};
  }
  transport::DeliveryOptions delivery =
      transport::DeliveryOptions::ReaderDefaults();
  delivery.auto_queue_age = false;
  delivery.max_queue_age_ms = option.max_queue_age_ms();
  if (!option.has_max_queue_age_ms() && primary &&
      option.qos_profile().durability() !=
          proto::QosDurabilityPolicy::DURABILITY_TRANSIENT_LOCAL &&
      option.qos_profile().history() !=
          proto::QosHistoryPolicy::HISTORY_KEEP_ALL) {
    delivery.max_queue_age_ms = 100;
  }
  delivery.lifespan_ms = option.lifespan_ms();
  delivery.source_clock_offset_ns = option.source_clock_offset_ns();
  delivery.future_tolerance_ms = option.future_tolerance_ms();
  return delivery;
}

/**
 * @brief .
 * The Component can process up to four channels of messages. The message type
 * is specified when the component is created. The Component is inherited from
 * ComponentBase. Your component can inherit from Component, and implement
 * Init() & Proc(...), They are picked up by the CyberRT. There are 4
 * specialization implementations.
 *
 * @tparam M0 the first message.
 * @tparam M1 the second message.
 * @tparam M2 the third message.
 * @tparam M3 the fourth message.
 * @warning The Init & Proc functions need to be overloaded, but don't want to
 * be called. They are called by the CyberRT Frame.
 *
 */
template <typename M0 = NullType, typename M1 = NullType,
          typename M2 = NullType, typename M3 = NullType>
class Component : public ComponentBase {
 public:
  Component() {}
  ~Component() override {}

  /**
   * @brief init the component by protobuf object.
   *
   * @param config which is defined in 'cyber/proto/component_conf.proto'
   *
   * @return returns true if successful, otherwise returns false
   */
  bool Initialize(const ComponentConfig& config) override;
  bool Process(const std::shared_ptr<M0>& msg0, const std::shared_ptr<M1>& msg1,
               const std::shared_ptr<M2>& msg2,
               const std::shared_ptr<M3>& msg3);

 private:
  /**
   * @brief The process logical of yours.
   *
   * @param msg0 the first channel message.
   * @param msg1 the second channel message.
   * @param msg2 the third channel message.
   * @param msg3 the fourth channel message.
   *
   * @return returns true if successful, otherwise returns false
   */
  virtual bool Proc(const std::shared_ptr<M0>& msg0,
                    const std::shared_ptr<M1>& msg1,
                    const std::shared_ptr<M2>& msg2,
                    const std::shared_ptr<M3>& msg3) = 0;
};

template <>
class Component<NullType, NullType, NullType, NullType> : public ComponentBase {
 public:
  Component() {}
  ~Component() override {}
  bool Initialize(const ComponentConfig& config) override;
};

template <typename M0>
class Component<M0, NullType, NullType, NullType> : public ComponentBase {
 public:
  Component() {}
  ~Component() override {}
  bool Initialize(const ComponentConfig& config) override;
  bool Process(const std::shared_ptr<M0>& msg);

 private:
  virtual bool Proc(const std::shared_ptr<M0>& msg) = 0;
};

template <typename M0, typename M1>
class Component<M0, M1, NullType, NullType> : public ComponentBase {
 public:
  Component() {}
  ~Component() override {}
  bool Initialize(const ComponentConfig& config) override;
  bool Process(const std::shared_ptr<M0>& msg0,
               const std::shared_ptr<M1>& msg1);

 private:
  virtual bool Proc(const std::shared_ptr<M0>& msg,
                    const std::shared_ptr<M1>& msg1) = 0;
};

template <typename M0, typename M1, typename M2>
class Component<M0, M1, M2, NullType> : public ComponentBase {
 public:
  Component() {}
  ~Component() override {}
  bool Initialize(const ComponentConfig& config) override;
  bool Process(const std::shared_ptr<M0>& msg0, const std::shared_ptr<M1>& msg1,
               const std::shared_ptr<M2>& msg2);

 private:
  virtual bool Proc(const std::shared_ptr<M0>& msg,
                    const std::shared_ptr<M1>& msg1,
                    const std::shared_ptr<M2>& msg2) = 0;
};

template <typename M0>
bool Component<M0, NullType, NullType, NullType>::Process(
    const std::shared_ptr<M0>& msg) {
  if (is_shutdown_.load()) {
    return true;
  }
  return Proc(msg);
}

inline bool Component<NullType, NullType, NullType>::Initialize(
    const ComponentConfig& config) {
  node_.reset(new Node(config.name()));
  LoadConfigFiles(config);
  if (!Init()) {
    AERROR << "Component Init() failed." << std::endl;
    return false;
  }
  return true;
}

template <typename M0>
bool Component<M0, NullType, NullType, NullType>::Initialize(
    const ComponentConfig& config) {
  node_.reset(new Node(config.name()));
  LoadConfigFiles(config);

  if (config.readers_size() < 1) {
    AERROR << "Invalid config file: too few readers.";
    return false;
  }

  if (!Init()) {
    AERROR << "Component Init() failed.";
    return false;
  }

  bool is_reality_mode = GlobalData::Instance()->IsRealityMode();

  ReaderConfig reader_cfg;
  reader_cfg.component_input = is_reality_mode;
  reader_cfg.channel_name = config.readers(0).channel();
  reader_cfg.qos_profile.CopyFrom(config.readers(0).qos_profile());
  reader_cfg.pending_queue_size = config.readers(0).pending_queue_size();
  const auto delivery0 =
      MakeComponentReaderDelivery(config.readers(0), true, is_reality_mode);
  reader_cfg.delivery = delivery0;

  auto role_attr = std::make_shared<proto::RoleAttributes>();
  role_attr->set_node_name(config.name());
  role_attr->set_channel_name(config.readers(0).channel());

  std::weak_ptr<Component<M0>> self =
      std::dynamic_pointer_cast<Component<M0>>(shared_from_this());
  auto func = [self, role_attr](const std::shared_ptr<M0>& msg) {
    auto start_time = Time::Now().ToMicrosecond();
    auto ptr = self.lock();
    if (ptr) {
      ptr->Process(msg);
    } else {
      AERROR << "Component object has been destroyed.";
    }
    auto end_time = Time::Now().ToMicrosecond();
    // sampling proc latency and cyber latency in microsecond
    uint64_t process_start_time;
    statistics::Statistics::Instance()->SamplingProcLatency<uint64_t>(
        *role_attr, end_time - start_time);
    if (statistics::Statistics::Instance()->GetProcStatus(
            *role_attr, &process_start_time) &&
        (start_time - process_start_time) > 0) {
      statistics::Statistics::Instance()->SamplingCyberLatency(
          *role_attr, start_time - process_start_time);
    }
  };

  std::shared_ptr<Reader<M0>> reader = nullptr;

  if (cyber_likely(is_reality_mode)) {
    reader = node_->CreateReader<M0>(reader_cfg);
  } else {
    reader = node_->CreateReader<M0>(reader_cfg, func);
  }

  if (reader == nullptr) {
    AERROR << "Component create reader failed.";
    return false;
  }
  AddReader(std::move(reader));

  if (cyber_unlikely(!is_reality_mode)) {
    if (is_shutdown_.load(std::memory_order_acquire)) {
      return RollbackComponentStart();
    }
    return true;
  }

  data::VisitorConfig conf = {readers_[0]->DispatchId(),
                              readers_[0]->PendingQueueSize(), delivery0};
  auto dv = std::make_shared<data::DataVisitor<M0>>(conf);
  croutine::RoutineFactory factory =
      croutine::CreateRoutineFactory<M0>(func, dv);
  return StartComponentTask(factory);
}

template <typename M0, typename M1>
bool Component<M0, M1, NullType, NullType>::Process(
    const std::shared_ptr<M0>& msg0, const std::shared_ptr<M1>& msg1) {
  if (is_shutdown_.load()) {
    return true;
  }
  return Proc(msg0, msg1);
}

template <typename M0, typename M1>
bool Component<M0, M1, NullType, NullType>::Initialize(
    const ComponentConfig& config) {
  node_.reset(new Node(config.name()));
  LoadConfigFiles(config);

  if (config.readers_size() < 2) {
    AERROR << "Invalid config file: too few readers.";
    return false;
  }

  if (!Init()) {
    AERROR << "Component Init() failed.";
    return false;
  }

  bool is_reality_mode = GlobalData::Instance()->IsRealityMode();

  ReaderConfig reader_cfg;
  reader_cfg.component_input = is_reality_mode;
  reader_cfg.channel_name = config.readers(1).channel();
  reader_cfg.qos_profile.CopyFrom(config.readers(1).qos_profile());
  reader_cfg.pending_queue_size = config.readers(1).pending_queue_size();
  const auto delivery1 =
      MakeComponentReaderDelivery(config.readers(1), false, is_reality_mode);
  reader_cfg.delivery = delivery1;

  auto reader1 = node_->template CreateReader<M1>(reader_cfg);

  reader_cfg.channel_name = config.readers(0).channel();
  reader_cfg.qos_profile.CopyFrom(config.readers(0).qos_profile());
  reader_cfg.pending_queue_size = config.readers(0).pending_queue_size();
  const auto delivery0 =
      MakeComponentReaderDelivery(config.readers(0), true, is_reality_mode);
  reader_cfg.delivery = delivery0;

  auto role_attr = std::make_shared<proto::RoleAttributes>();
  role_attr->set_node_name(config.name());
  role_attr->set_channel_name(config.readers(0).channel());

  std::shared_ptr<Reader<M0>> reader0 = nullptr;
  if (cyber_likely(is_reality_mode)) {
    reader0 = node_->template CreateReader<M0>(reader_cfg);
  } else {
    std::weak_ptr<Component<M0, M1>> self =
        std::dynamic_pointer_cast<Component<M0, M1>>(shared_from_this());

    auto blocker1 = blocker::BlockerManager::Instance()->GetBlocker<M1>(
        config.readers(1).channel());

    auto func = [self, blocker1, role_attr](const std::shared_ptr<M0>& msg0) {
      auto start_time = Time::Now().ToMicrosecond();
      auto ptr = self.lock();
      if (ptr) {
        if (!blocker1->IsPublishedEmpty()) {
          auto msg1 = blocker1->GetLatestPublishedPtr();
          ptr->Process(msg0, msg1);
          auto end_time = Time::Now().ToMicrosecond();
          // sampling proc latency and cyber latency in microsecond
          uint64_t process_start_time;
          statistics::Statistics::Instance()->SamplingProcLatency<uint64_t>(
              *role_attr, end_time - start_time);
          if (statistics::Statistics::Instance()->GetProcStatus(
                  *role_attr, &process_start_time) &&
              (start_time - process_start_time) > 0) {
            statistics::Statistics::Instance()->SamplingCyberLatency(
                *role_attr, start_time - process_start_time);
          }
        }
      } else {
        AERROR << "Component object has been destroyed.";
      }
    };

    reader0 = node_->template CreateReader<M0>(reader_cfg, func);
  }
  if (reader0 == nullptr || reader1 == nullptr) {
    AERROR << "Component create reader failed.";
    return false;
  }
  AddReader(std::move(reader0));
  AddReader(std::move(reader1));

  if (cyber_unlikely(!is_reality_mode)) {
    if (is_shutdown_.load(std::memory_order_acquire)) {
      return RollbackComponentStart();
    }
    return true;
  }

  std::weak_ptr<Component<M0, M1>> self =
      std::dynamic_pointer_cast<Component<M0, M1>>(shared_from_this());
  auto func = [self, role_attr](const std::shared_ptr<M0>& msg0,
                                const std::shared_ptr<M1>& msg1) {
    auto start_time = Time::Now().ToMicrosecond();
    auto ptr = self.lock();
    if (ptr) {
      ptr->Process(msg0, msg1);
      auto end_time = Time::Now().ToMicrosecond();
      // sampling proc latency and cyber latency in microsecond
      uint64_t process_start_time;
      statistics::Statistics::Instance()->SamplingProcLatency<uint64_t>(
          *role_attr, end_time - start_time);
      if (statistics::Statistics::Instance()->GetProcStatus(
              *role_attr, &process_start_time) &&
          (start_time - process_start_time) > 0) {
        statistics::Statistics::Instance()->SamplingCyberLatency(
            *role_attr, start_time - process_start_time);
      }
    } else {
      AERROR << "Component object has been destroyed.";
    }
  };

  std::vector<data::VisitorConfig> config_list;
  config_list.emplace_back(readers_[0]->DispatchId(),
                           readers_[0]->PendingQueueSize(), delivery0);
  config_list.emplace_back(readers_[1]->DispatchId(),
                           readers_[1]->PendingQueueSize(), delivery1);
  auto dv = std::make_shared<data::DataVisitor<M0, M1>>(config_list);
  croutine::RoutineFactory factory =
      croutine::CreateRoutineFactory<M0, M1>(func, dv);
  return StartComponentTask(factory);
}

template <typename M0, typename M1, typename M2>
bool Component<M0, M1, M2, NullType>::Process(const std::shared_ptr<M0>& msg0,
                                              const std::shared_ptr<M1>& msg1,
                                              const std::shared_ptr<M2>& msg2) {
  if (is_shutdown_.load()) {
    return true;
  }
  return Proc(msg0, msg1, msg2);
}

template <typename M0, typename M1, typename M2>
bool Component<M0, M1, M2, NullType>::Initialize(
    const ComponentConfig& config) {
  node_.reset(new Node(config.name()));
  LoadConfigFiles(config);

  if (config.readers_size() < 3) {
    AERROR << "Invalid config file: too few readers.";
    return false;
  }

  if (!Init()) {
    AERROR << "Component Init() failed.";
    return false;
  }

  bool is_reality_mode = GlobalData::Instance()->IsRealityMode();

  ReaderConfig reader_cfg;
  reader_cfg.component_input = is_reality_mode;
  reader_cfg.channel_name = config.readers(1).channel();
  reader_cfg.qos_profile.CopyFrom(config.readers(1).qos_profile());
  reader_cfg.pending_queue_size = config.readers(1).pending_queue_size();
  const auto delivery1 =
      MakeComponentReaderDelivery(config.readers(1), false, is_reality_mode);
  reader_cfg.delivery = delivery1;

  auto reader1 = node_->template CreateReader<M1>(reader_cfg);

  reader_cfg.channel_name = config.readers(2).channel();
  reader_cfg.qos_profile.CopyFrom(config.readers(2).qos_profile());
  reader_cfg.pending_queue_size = config.readers(2).pending_queue_size();
  const auto delivery2 =
      MakeComponentReaderDelivery(config.readers(2), false, is_reality_mode);
  reader_cfg.delivery = delivery2;

  auto reader2 = node_->template CreateReader<M2>(reader_cfg);

  reader_cfg.channel_name = config.readers(0).channel();
  reader_cfg.qos_profile.CopyFrom(config.readers(0).qos_profile());
  reader_cfg.pending_queue_size = config.readers(0).pending_queue_size();
  const auto delivery0 =
      MakeComponentReaderDelivery(config.readers(0), true, is_reality_mode);
  reader_cfg.delivery = delivery0;

  auto role_attr = std::make_shared<proto::RoleAttributes>();
  role_attr->set_node_name(config.name());
  role_attr->set_channel_name(config.readers(0).channel());

  std::shared_ptr<Reader<M0>> reader0 = nullptr;
  if (cyber_likely(is_reality_mode)) {
    reader0 = node_->template CreateReader<M0>(reader_cfg);
  } else {
    std::weak_ptr<Component<M0, M1, M2, NullType>> self =
        std::dynamic_pointer_cast<Component<M0, M1, M2, NullType>>(
            shared_from_this());

    auto blocker1 = blocker::BlockerManager::Instance()->GetBlocker<M1>(
        config.readers(1).channel());
    auto blocker2 = blocker::BlockerManager::Instance()->GetBlocker<M2>(
        config.readers(2).channel());

    auto func = [self, blocker1, blocker2,
                 role_attr](const std::shared_ptr<M0>& msg0) {
      auto start_time = Time::Now().ToMicrosecond();
      auto ptr = self.lock();
      if (ptr) {
        if (!blocker1->IsPublishedEmpty() && !blocker2->IsPublishedEmpty()) {
          auto msg1 = blocker1->GetLatestPublishedPtr();
          auto msg2 = blocker2->GetLatestPublishedPtr();
          ptr->Process(msg0, msg1, msg2);
          auto end_time = Time::Now().ToMicrosecond();
          // sampling proc latency and cyber latency in microsecond
          uint64_t process_start_time;
          statistics::Statistics::Instance()->SamplingProcLatency<uint64_t>(
              *role_attr, end_time - start_time);
          if (statistics::Statistics::Instance()->GetProcStatus(
                  *role_attr, &process_start_time) &&
              (start_time - process_start_time) > 0) {
            statistics::Statistics::Instance()->SamplingCyberLatency(
                *role_attr, start_time - process_start_time);
          }
        }
      } else {
        AERROR << "Component object has been destroyed.";
      }
    };

    reader0 = node_->template CreateReader<M0>(reader_cfg, func);
  }

  if (reader0 == nullptr || reader1 == nullptr || reader2 == nullptr) {
    AERROR << "Component create reader failed.";
    return false;
  }
  AddReader(std::move(reader0));
  AddReader(std::move(reader1));
  AddReader(std::move(reader2));

  if (cyber_unlikely(!is_reality_mode)) {
    if (is_shutdown_.load(std::memory_order_acquire)) {
      return RollbackComponentStart();
    }
    return true;
  }

  std::weak_ptr<Component<M0, M1, M2, NullType>> self =
      std::dynamic_pointer_cast<Component<M0, M1, M2, NullType>>(
          shared_from_this());
  auto func = [self, role_attr](const std::shared_ptr<M0>& msg0,
                                const std::shared_ptr<M1>& msg1,
                                const std::shared_ptr<M2>& msg2) {
    auto start_time = Time::Now().ToMicrosecond();
    auto ptr = self.lock();
    if (ptr) {
      ptr->Process(msg0, msg1, msg2);
      auto end_time = Time::Now().ToMicrosecond();
      // sampling proc latency and cyber latency in microsecond
      uint64_t process_start_time;
      statistics::Statistics::Instance()->SamplingProcLatency<uint64_t>(
          *role_attr, end_time - start_time);
      if (statistics::Statistics::Instance()->GetProcStatus(
              *role_attr, &process_start_time) &&
          (start_time - process_start_time) > 0) {
        statistics::Statistics::Instance()->SamplingCyberLatency(
            *role_attr, start_time - process_start_time);
      }
    } else {
      AERROR << "Component object has been destroyed.";
    }
  };

  std::vector<data::VisitorConfig> config_list;
  config_list.emplace_back(readers_[0]->DispatchId(),
                           readers_[0]->PendingQueueSize(), delivery0);
  config_list.emplace_back(readers_[1]->DispatchId(),
                           readers_[1]->PendingQueueSize(), delivery1);
  config_list.emplace_back(readers_[2]->DispatchId(),
                           readers_[2]->PendingQueueSize(), delivery2);
  auto dv = std::make_shared<data::DataVisitor<M0, M1, M2>>(config_list);
  croutine::RoutineFactory factory =
      croutine::CreateRoutineFactory<M0, M1, M2>(func, dv);
  return StartComponentTask(factory);
}

template <typename M0, typename M1, typename M2, typename M3>
bool Component<M0, M1, M2, M3>::Process(const std::shared_ptr<M0>& msg0,
                                        const std::shared_ptr<M1>& msg1,
                                        const std::shared_ptr<M2>& msg2,
                                        const std::shared_ptr<M3>& msg3) {
  if (is_shutdown_.load()) {
    return true;
  }
  return Proc(msg0, msg1, msg2, msg3);
}

template <typename M0, typename M1, typename M2, typename M3>
bool Component<M0, M1, M2, M3>::Initialize(const ComponentConfig& config) {
  node_.reset(new Node(config.name()));
  LoadConfigFiles(config);

  if (config.readers_size() < 4) {
    AERROR << "Invalid config file: too few readers_." << std::endl;
    return false;
  }

  if (!Init()) {
    AERROR << "Component Init() failed." << std::endl;
    return false;
  }

  bool is_reality_mode = GlobalData::Instance()->IsRealityMode();

  ReaderConfig reader_cfg;
  reader_cfg.component_input = is_reality_mode;
  reader_cfg.channel_name = config.readers(1).channel();
  reader_cfg.qos_profile.CopyFrom(config.readers(1).qos_profile());
  reader_cfg.pending_queue_size = config.readers(1).pending_queue_size();
  const auto delivery1 =
      MakeComponentReaderDelivery(config.readers(1), false, is_reality_mode);
  reader_cfg.delivery = delivery1;

  auto reader1 = node_->template CreateReader<M1>(reader_cfg);

  reader_cfg.channel_name = config.readers(2).channel();
  reader_cfg.qos_profile.CopyFrom(config.readers(2).qos_profile());
  reader_cfg.pending_queue_size = config.readers(2).pending_queue_size();
  const auto delivery2 =
      MakeComponentReaderDelivery(config.readers(2), false, is_reality_mode);
  reader_cfg.delivery = delivery2;

  auto reader2 = node_->template CreateReader<M2>(reader_cfg);

  reader_cfg.channel_name = config.readers(3).channel();
  reader_cfg.qos_profile.CopyFrom(config.readers(3).qos_profile());
  reader_cfg.pending_queue_size = config.readers(3).pending_queue_size();
  const auto delivery3 =
      MakeComponentReaderDelivery(config.readers(3), false, is_reality_mode);
  reader_cfg.delivery = delivery3;

  auto reader3 = node_->template CreateReader<M3>(reader_cfg);

  reader_cfg.channel_name = config.readers(0).channel();
  reader_cfg.qos_profile.CopyFrom(config.readers(0).qos_profile());
  reader_cfg.pending_queue_size = config.readers(0).pending_queue_size();
  const auto delivery0 =
      MakeComponentReaderDelivery(config.readers(0), true, is_reality_mode);
  reader_cfg.delivery = delivery0;

  auto role_attr = std::make_shared<proto::RoleAttributes>();
  role_attr->set_node_name(config.name());
  role_attr->set_channel_name(config.readers(0).channel());

  std::shared_ptr<Reader<M0>> reader0 = nullptr;
  if (cyber_likely(is_reality_mode)) {
    reader0 = node_->template CreateReader<M0>(reader_cfg);
  } else {
    std::weak_ptr<Component<M0, M1, M2, M3>> self =
        std::dynamic_pointer_cast<Component<M0, M1, M2, M3>>(
            shared_from_this());

    auto blocker1 = blocker::BlockerManager::Instance()->GetBlocker<M1>(
        config.readers(1).channel());
    auto blocker2 = blocker::BlockerManager::Instance()->GetBlocker<M2>(
        config.readers(2).channel());
    auto blocker3 = blocker::BlockerManager::Instance()->GetBlocker<M3>(
        config.readers(3).channel());

    auto func = [self, blocker1, blocker2, blocker3,
                 role_attr](const std::shared_ptr<M0>& msg0) {
      auto start_time = Time::Now().ToMicrosecond();
      auto ptr = self.lock();
      if (ptr) {
        if (!blocker1->IsPublishedEmpty() && !blocker2->IsPublishedEmpty() &&
            !blocker3->IsPublishedEmpty()) {
          auto msg1 = blocker1->GetLatestPublishedPtr();
          auto msg2 = blocker2->GetLatestPublishedPtr();
          auto msg3 = blocker3->GetLatestPublishedPtr();
          ptr->Process(msg0, msg1, msg2, msg3);
          auto end_time = Time::Now().ToMicrosecond();
          // sampling proc latency and cyber latency in microsecond
          uint64_t process_start_time;
          statistics::Statistics::Instance()->SamplingProcLatency<uint64_t>(
              *role_attr, end_time - start_time);
          if (statistics::Statistics::Instance()->GetProcStatus(
                  *role_attr, &process_start_time) &&
              (start_time - process_start_time) > 0) {
            statistics::Statistics::Instance()->SamplingCyberLatency(
                *role_attr, start_time - process_start_time);
          }
        }
      } else {
        AERROR << "Component object has been destroyed.";
      }
    };

    reader0 = node_->template CreateReader<M0>(reader_cfg, func);
  }

  if (reader0 == nullptr || reader1 == nullptr || reader2 == nullptr ||
      reader3 == nullptr) {
    AERROR << "Component create reader failed." << std::endl;
    return false;
  }
  AddReader(std::move(reader0));
  AddReader(std::move(reader1));
  AddReader(std::move(reader2));
  AddReader(std::move(reader3));

  if (cyber_unlikely(!is_reality_mode)) {
    if (is_shutdown_.load(std::memory_order_acquire)) {
      return RollbackComponentStart();
    }
    return true;
  }

  std::weak_ptr<Component<M0, M1, M2, M3>> self =
      std::dynamic_pointer_cast<Component<M0, M1, M2, M3>>(shared_from_this());
  auto func = [self, role_attr](const std::shared_ptr<M0>& msg0,
                                const std::shared_ptr<M1>& msg1,
                                const std::shared_ptr<M2>& msg2,
                                const std::shared_ptr<M3>& msg3) {
    auto start_time = Time::Now().ToMicrosecond();
    auto ptr = self.lock();
    if (ptr) {
      ptr->Process(msg0, msg1, msg2, msg3);
      auto end_time = Time::Now().ToMicrosecond();
      // sampling proc latency and cyber latency in microsecond
      uint64_t process_start_time;
      statistics::Statistics::Instance()->SamplingProcLatency<uint64_t>(
          *role_attr, end_time - start_time);
      if (statistics::Statistics::Instance()->GetProcStatus(
              *role_attr, &process_start_time) &&
          (start_time - process_start_time) > 0) {
        statistics::Statistics::Instance()->SamplingCyberLatency(
            *role_attr, start_time - process_start_time);
      }
    } else {
      AERROR << "Component object has been destroyed." << std::endl;
    }
  };

  std::vector<data::VisitorConfig> config_list;
  config_list.emplace_back(readers_[0]->DispatchId(),
                           readers_[0]->PendingQueueSize(), delivery0);
  config_list.emplace_back(readers_[1]->DispatchId(),
                           readers_[1]->PendingQueueSize(), delivery1);
  config_list.emplace_back(readers_[2]->DispatchId(),
                           readers_[2]->PendingQueueSize(), delivery2);
  config_list.emplace_back(readers_[3]->DispatchId(),
                           readers_[3]->PendingQueueSize(), delivery3);
  auto dv = std::make_shared<data::DataVisitor<M0, M1, M2, M3>>(config_list);
  croutine::RoutineFactory factory =
      croutine::CreateRoutineFactory<M0, M1, M2, M3>(func, dv);
  return StartComponentTask(factory);
}

#define CYBER_REGISTER_COMPONENT(name) \
  CLASS_LOADER_REGISTER_CLASS(name, apollo::cyber::ComponentBase)

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_COMPONENT_COMPONENT_H_
