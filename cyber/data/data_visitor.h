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

#ifndef CYBER_DATA_DATA_VISITOR_H_
#define CYBER_DATA_DATA_VISITOR_H_

#include <algorithm>
#include <functional>
#include <memory>
#include <utility>
#include <vector>

#include "cyber/common/log.h"
#include "cyber/data/channel_buffer.h"
#include "cyber/data/data_dispatcher.h"
#include "cyber/data/data_visitor_base.h"
#include "cyber/data/delivery_stamp.h"
#include "cyber/data/fusion/all_latest.h"
#include "cyber/data/fusion/data_fusion.h"

namespace apollo {
namespace cyber {
namespace data {

struct VisitorConfig {
  VisitorConfig(uint64_t id, uint32_t size,
                transport::DeliveryOptions policy = {})
      : channel_id(id), queue_size(size), policy(std::move(policy)) {}
  uint64_t channel_id;
  uint32_t queue_size;
  transport::DeliveryOptions policy;
};

template <typename T>
using BufferType = CacheBuffer<std::shared_ptr<T>>;

template <typename M0, typename M1 = NullType, typename M2 = NullType,
          typename M3 = NullType>
class DataVisitor : public DataVisitorBase {
 public:
  explicit DataVisitor(const std::vector<VisitorConfig>& configs)
      : policy_m0_(configs[0].policy),
        policy_m1_(configs[1].policy),
        policy_m2_(configs[2].policy),
        policy_m3_(configs[3].policy),
        buffer_m0_(configs[0].channel_id,
                   new BufferType<M0>(configs[0].queue_size)),
        buffer_m1_(configs[1].channel_id,
                   new BufferType<M1>(configs[1].queue_size)),
        buffer_m2_(configs[2].channel_id,
                   new BufferType<M2>(configs[2].queue_size)),
        buffer_m3_(configs[3].channel_id,
                   new BufferType<M3>(configs[3].queue_size)) {
    DataDispatcher<M0>::Instance()->AddBuffer(buffer_m0_);
    DataDispatcher<M1>::Instance()->AddBuffer(buffer_m1_);
    DataDispatcher<M2>::Instance()->AddBuffer(buffer_m2_);
    DataDispatcher<M3>::Instance()->AddBuffer(buffer_m3_);
    data_notifier_->AddNotifier(buffer_m0_.channel_id(), notifier_);
    data_fusion_ = new fusion::AllLatest<M0, M1, M2, M3>(
        buffer_m0_, buffer_m1_, buffer_m2_, buffer_m3_);
  }

  ~DataVisitor() {
    if (data_fusion_) {
      delete data_fusion_;
      data_fusion_ = nullptr;
    }
  }

  bool TryFetch(std::shared_ptr<M0>& m0, std::shared_ptr<M1>& m1,    // NOLINT
                std::shared_ptr<M2>& m2, std::shared_ptr<M3>& m3) {  // NOLINT
    for (;;) {
      std::shared_ptr<M0> t0;
      std::shared_ptr<M1> t1;
      std::shared_ptr<M2> t2;
      std::shared_ptr<M3> t3;
      if (!data_fusion_->Fusion(&next_msg_index_, t0, t1, t2, t3)) {
        return false;
      }
      if (SampleExpired(t0, policy_m0_) || SampleExpired(t1, policy_m1_) ||
          SampleExpired(t2, policy_m2_) || SampleExpired(t3, policy_m3_)) {
        ++next_msg_index_;
        continue;
      }
      m0 = std::move(t0);
      m1 = std::move(t1);
      m2 = std::move(t2);
      m3 = std::move(t3);
      ++next_msg_index_;
      return true;
    }
  }

 private:
  fusion::DataFusion<M0, M1, M2, M3>* data_fusion_ = nullptr;
  transport::DeliveryOptions policy_m0_;
  transport::DeliveryOptions policy_m1_;
  transport::DeliveryOptions policy_m2_;
  transport::DeliveryOptions policy_m3_;
  ChannelBuffer<M0> buffer_m0_;
  ChannelBuffer<M1> buffer_m1_;
  ChannelBuffer<M2> buffer_m2_;
  ChannelBuffer<M3> buffer_m3_;
};

template <typename M0, typename M1, typename M2>
class DataVisitor<M0, M1, M2, NullType> : public DataVisitorBase {
 public:
  explicit DataVisitor(const std::vector<VisitorConfig>& configs)
      : policy_m0_(configs[0].policy),
        policy_m1_(configs[1].policy),
        policy_m2_(configs[2].policy),
        buffer_m0_(configs[0].channel_id,
                   new BufferType<M0>(configs[0].queue_size)),
        buffer_m1_(configs[1].channel_id,
                   new BufferType<M1>(configs[1].queue_size)),
        buffer_m2_(configs[2].channel_id,
                   new BufferType<M2>(configs[2].queue_size)) {
    DataDispatcher<M0>::Instance()->AddBuffer(buffer_m0_);
    DataDispatcher<M1>::Instance()->AddBuffer(buffer_m1_);
    DataDispatcher<M2>::Instance()->AddBuffer(buffer_m2_);
    data_notifier_->AddNotifier(buffer_m0_.channel_id(), notifier_);
    data_fusion_ =
        new fusion::AllLatest<M0, M1, M2>(buffer_m0_, buffer_m1_, buffer_m2_);
  }

  ~DataVisitor() {
    if (data_fusion_) {
      delete data_fusion_;
      data_fusion_ = nullptr;
    }
  }

  bool TryFetch(std::shared_ptr<M0>& m0, std::shared_ptr<M1>& m1,  // NOLINT
                std::shared_ptr<M2>& m2) {                         // NOLINT
    for (;;) {
      std::shared_ptr<M0> t0;
      std::shared_ptr<M1> t1;
      std::shared_ptr<M2> t2;
      if (!data_fusion_->Fusion(&next_msg_index_, t0, t1, t2)) {
        return false;
      }
      if (SampleExpired(t0, policy_m0_) || SampleExpired(t1, policy_m1_) ||
          SampleExpired(t2, policy_m2_)) {
        ++next_msg_index_;
        continue;
      }
      m0 = std::move(t0);
      m1 = std::move(t1);
      m2 = std::move(t2);
      ++next_msg_index_;
      return true;
    }
  }

 private:
  fusion::DataFusion<M0, M1, M2>* data_fusion_ = nullptr;
  transport::DeliveryOptions policy_m0_;
  transport::DeliveryOptions policy_m1_;
  transport::DeliveryOptions policy_m2_;
  ChannelBuffer<M0> buffer_m0_;
  ChannelBuffer<M1> buffer_m1_;
  ChannelBuffer<M2> buffer_m2_;
};

template <typename M0, typename M1>
class DataVisitor<M0, M1, NullType, NullType> : public DataVisitorBase {
 public:
  explicit DataVisitor(const std::vector<VisitorConfig>& configs)
      : policy_m0_(configs[0].policy),
        policy_m1_(configs[1].policy),
        buffer_m0_(configs[0].channel_id,
                   new BufferType<M0>(configs[0].queue_size)),
        buffer_m1_(configs[1].channel_id,
                   new BufferType<M1>(configs[1].queue_size)) {
    DataDispatcher<M0>::Instance()->AddBuffer(buffer_m0_);
    DataDispatcher<M1>::Instance()->AddBuffer(buffer_m1_);
    data_notifier_->AddNotifier(buffer_m0_.channel_id(), notifier_);
    data_fusion_ = new fusion::AllLatest<M0, M1>(buffer_m0_, buffer_m1_);
  }

  ~DataVisitor() {
    if (data_fusion_) {
      delete data_fusion_;
      data_fusion_ = nullptr;
    }
  }

  bool TryFetch(std::shared_ptr<M0>& m0, std::shared_ptr<M1>& m1) {  // NOLINT
    for (;;) {
      std::shared_ptr<M0> t0;
      std::shared_ptr<M1> t1;
      if (!data_fusion_->Fusion(&next_msg_index_, t0, t1)) {
        return false;
      }
      if (SampleExpired(t0, policy_m0_) || SampleExpired(t1, policy_m1_)) {
        ++next_msg_index_;
        continue;
      }
      m0 = std::move(t0);
      m1 = std::move(t1);
      ++next_msg_index_;
      return true;
    }
  }

 private:
  fusion::DataFusion<M0, M1>* data_fusion_ = nullptr;
  transport::DeliveryOptions policy_m0_;
  transport::DeliveryOptions policy_m1_;
  ChannelBuffer<M0> buffer_m0_;
  ChannelBuffer<M1> buffer_m1_;
};

template <typename M0>
class DataVisitor<M0, NullType, NullType, NullType> : public DataVisitorBase {
 public:
  explicit DataVisitor(const VisitorConfig& configs)
      : policy_(configs.policy),
        buffer_(configs.channel_id, new BufferType<M0>(configs.queue_size)) {
    DataDispatcher<M0>::Instance()->AddBuffer(buffer_);
    data_notifier_->AddNotifier(buffer_.channel_id(), notifier_);
  }

  DataVisitor(uint64_t channel_id, uint32_t queue_size,
              transport::DeliveryOptions policy = {})
      : policy_(std::move(policy)),
        buffer_(channel_id, new BufferType<M0>(queue_size)) {
    DataDispatcher<M0>::Instance()->AddBuffer(buffer_);
    data_notifier_->AddNotifier(buffer_.channel_id(), notifier_);
  }

  bool TryFetch(std::shared_ptr<M0>& m0) {  // NOLINT
    for (;;) {
      std::shared_ptr<M0> tmp;
      if (!buffer_.Fetch(&next_msg_index_, tmp)) {
        return false;
      }
      if (SampleExpired(tmp, policy_)) {
        ++next_msg_index_;
        continue;
      }
      m0 = std::move(tmp);
      ++next_msg_index_;
      return true;
    }
  }

 private:
  transport::DeliveryOptions policy_;
  ChannelBuffer<M0> buffer_;
};

}  // namespace data
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_DATA_DATA_VISITOR_H_
